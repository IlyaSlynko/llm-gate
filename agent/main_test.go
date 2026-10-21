package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	tokA = "lgt_bob_" + strings.Repeat("a1", 32)
	tokB = "lgt_bob_" + strings.Repeat("b2", 32)
)

func testOpts(t *testing.T) options {
	return options{dev: "bob", region: "us-east-1", gate: exampleGate, dir: filepath.Join(t.TempDir(), "llm-gate"),
		interval: defaultInterval}
}

func TestParseToken(t *testing.T) {
	for _, tc := range []struct {
		doc string
		ok  bool
	}{
		{`{"token":"` + tokA + `","prev_valid_until":null}`, true},
		{`{"token":"` + strings.Replace(tokA, "bob", "dave", 1) + `"}`, false},
		{`{"token":"` + tokA + `x"}`, false},
		{`{"token":""}`, false},
		{`not json`, false},
	} {
		got, err := parseToken("bob", tc.doc)
		if (err == nil) != tc.ok || (tc.ok && got != tokA) {
			t.Errorf("parseToken(%q) = %q, %v", tc.doc, got, err)
		}
	}
}

func TestNormalizeGate(t *testing.T) {
	for in, want := range map[string]string{
		"https://llm-gate.example.com/": "https://llm-gate.example.com",
		"http://100.64.0.10:8080":       "http://100.64.0.10:8080",
	} {
		if got, err := normalizeGate(in); err != nil || got != want {
			t.Errorf("normalizeGate(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"ftp://x", "https://x/?a=1", "https://u:p@x", "https://x/a b", "llm-gate", "https://x/%25"} {
		if got, err := normalizeGate(in); err == nil {
			t.Errorf("normalizeGate(%q) = %q, want error", in, got)
		}
	}
}

func TestNormalizeRejects(t *testing.T) {
	for name, mut := range map[string]func(*options){
		"dev":      func(o *options) { o.dev = "Bob" },
		"profile":  func(o *options) { o.profile = "a b" },
		"region":   func(o *options) { o.region = "us-east" },
		"interval": func(o *options) { o.interval = 30 * time.Second },
		"dir":      func(o *options) { o.dir = "/tmp/a b" },
	} {
		o := testOpts(t)
		mut(&o)
		if o.normalize() == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestRenderEnv(t *testing.T) {
	o := testOpts(t)
	env := string(renderEnv(tokA, o))
	if !strings.Contains(env, "OPENAI_API_KEY="+tokA+"\n") || !strings.Contains(env, "OPENROUTER_API_KEY="+tokA+"\n") ||
		strings.Contains(env, "BASE_URL") {
		t.Fatalf("env without urls:\n%s", env)
	}
	o.urls = true
	env = string(renderEnv(tokA, o))
	for _, want := range []string{"OPENAI_BASE_URL=" + exampleGate + "/openai/v1\n", "OPENROUTER_BASE_URL=" + exampleGate + "/openrouter/api/v1\n"} {
		if !strings.Contains(env, want) {
			t.Fatalf("env with urls lacks %q:\n%s", want, env)
		}
	}
}

func TestRefreshWritesOnlyOnChange(t *testing.T) {
	o := testOpts(t)
	cur := tokA
	fetch := func(context.Context) (string, error) { return cur, nil }
	changed, fp, err := refresh(context.Background(), o, fetch)
	if err != nil || !changed || fp != fingerprint(tokA) {
		t.Fatalf("first refresh: %v %q %v", changed, fp, err)
	}
	for _, name := range []string{"token", "env"} {
		st, err := os.Stat(filepath.Join(o.dir, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, st.Mode(), err)
		}
	}
	if st, _ := os.Stat(o.dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	if changed, _, _ := refresh(context.Background(), o, fetch); changed {
		t.Fatal("unchanged token rewrote files")
	}
	cur = tokB
	if changed, _, _ := refresh(context.Background(), o, fetch); !changed {
		t.Fatal("rotated token not written")
	}
	if b, _ := os.ReadFile(filepath.Join(o.dir, "token")); string(b) != tokB+"\n" {
		t.Fatalf("token file %q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(o.dir, ".*tmp*")); len(left) > 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestRefreshKeepsFilesOnError(t *testing.T) {
	o := testOpts(t)
	if _, _, err := refresh(context.Background(), o, func(context.Context) (string, error) { return tokA, nil }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := refresh(context.Background(), o, func(context.Context) (string, error) { return "", errors.New("denied") }); err == nil {
		t.Fatal("want error")
	}
	if b, _ := os.ReadFile(filepath.Join(o.dir, "token")); string(b) != tokA+"\n" {
		t.Fatalf("token file changed on error: %q", b)
	}
}

func TestRunLoopRetriesAndWakes(t *testing.T) {
	o := testOpts(t)
	o.interval = 20 * time.Millisecond
	var calls atomic.Int32
	fetch := func(context.Context) (string, error) {
		if calls.Add(1) == 1 {
			return "", errors.New("transient")
		}
		return tokA, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		runLoop(ctx, o, fetch, make(chan os.Signal), slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if b, err := os.ReadFile(filepath.Join(o.dir, "token")); err == nil && string(b) == tokA+"\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("token not written after a failed first attempt")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("loop did not stop on cancel")
	}
}

func TestAdoptServiceEnv(t *testing.T) {
	t.Setenv("AWS_PROFILE", "work")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/tmp/creds")
	o := testOpts(t)
	envKeys, err := adoptServiceEnv(&o)
	if err != nil || !envKeys || o.profile != "work" {
		t.Fatalf("adoptServiceEnv: %v %v profile=%q", envKeys, err, o.profile)
	}
	for _, k := range []string{"AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SHARED_CREDENTIALS_FILE"} {
		if _, ok := os.LookupEnv(k); ok {
			t.Errorf("%s still set", k)
		}
	}

	t.Setenv("AWS_PROFILE", "other")
	o.profile = "flag"
	if _, err := adoptServiceEnv(&o); err != nil || o.profile != "flag" {
		t.Fatalf("--profile must win over AWS_PROFILE: %q %v", o.profile, err)
	}
	t.Setenv("AWS_PROFILE", "bad profile")
	o.profile = ""
	if _, err := adoptServiceEnv(&o); err == nil {
		t.Fatal("want error for a bad AWS_PROFILE")
	}
}

func TestEmailOrDev(t *testing.T) {
	o := testOpts(t)
	o.dev, o.email = "", " Bob@Example.com "
	if err := o.normalize(); err != nil || o.email != "bob@example.com" {
		t.Fatalf("email normalize: %q %v", o.email, err)
	}
	for name, mut := range map[string]func(*options){
		"neither":           func(o *options) { o.dev, o.email = "", "" },
		"both":              func(o *options) { o.dev, o.email = "bob", "bob@example.com" },
		"bad email":         func(o *options) { o.dev, o.email = "", "bob@example" },
		"percent":           func(o *options) { o.dev, o.email = "", "i%n@example.com" },
		"space":             func(o *options) { o.dev, o.email = "", "i n@example.com" },
		"urls without gate": func(o *options) { o.gate, o.urls = "", true },
	} {
		o := testOpts(t)
		mut(&o)
		if o.normalize() == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestLookupDev(t *testing.T) {
	doc := `{"devs": {"bob@example.com": {"dev": "bob", "iam_user": "BobSmith"}, "bad@example.com": {"dev": "../x"}}}`
	if e, err := lookupDev(doc, "bob@example.com"); err != nil || e != (dirEntry{Dev: "bob", IAMUser: "BobSmith"}) {
		t.Fatalf("lookup: %+v %v", e, err)
	}
	if _, err := lookupDev(doc, "carol@example.com"); !errors.Is(err, errNotRegistered) {
		t.Fatalf("unknown email: %v", err)
	}
	if _, err := lookupDev(doc, "bad@example.com"); err == nil {
		t.Fatal("bad name in the directory must be rejected")
	}
	if _, err := lookupDev("nope", "bob@example.com"); err == nil {
		t.Fatal("non-JSON directory must be rejected")
	}
	if got := iamUserName("arn:aws:iam::123456789012:user/BobSmith"); got != "BobSmith" {
		t.Fatalf("iamUserName = %q", got)
	}
}

func TestRenderUnit(t *testing.T) {
	o := testOpts(t)
	unit := string(renderUnit("/home/bob/.local/bin/llm-gate-agent", o))
	want := "ExecStart=/home/bob/.local/bin/llm-gate-agent run --dev bob --region us-east-1 --gate " + exampleGate +
		" --interval 15m0s --dir " + o.dir + "\n"
	if !strings.Contains(unit, want) || !strings.Contains(unit, "ExecReload=/bin/kill -HUP $MAINPID") {
		t.Fatalf("unit:\n%s", unit)
	}
	o.profile, o.urls = "work", true
	if unit := string(renderUnit("/b", o)); !strings.Contains(unit, " --profile work --urls\n") {
		t.Fatalf("unit with profile/urls:\n%s", unit)
	}
	o.dev, o.email = "", "bob@example.com"
	if unit := string(renderUnit("/b", o)); !strings.Contains(unit, "ExecStart=/b run --email bob@example.com --region") ||
		strings.Contains(unit, "--dev") {
		t.Fatalf("unit with email:\n%s", unit)
	}
	o.gate, o.urls = "", false
	if unit := string(renderUnit("/b", o)); strings.Contains(unit, "--gate") {
		t.Fatalf("unit without gate:\n%s", unit)
	}
}
