package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSM struct {
	mu    sync.Mutex
	vals  map[string]string // id, or id + "@" + stage for non-current stages
	errs  map[string]error
	calls map[string]int
	hooks map[string]func(call int) // runs after the value is read, before it is returned
}

func (f *fakeSM) Get(_ context.Context, id, stage string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if stage != "" {
		id += "@" + stage
	}
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[id]++
	if err := f.errs[id]; err != nil {
		return "", err
	}
	v, ok := f.vals[id]
	if hook := f.hooks[id]; hook != nil {
		n := f.calls[id]
		f.mu.Unlock()
		hook(n)
		f.mu.Lock()
	}
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

func (f *fakeSM) hook(id string, fn func(call int)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hooks == nil {
		f.hooks = map[string]func(int){}
	}
	f.hooks[id] = fn
}

func machines(doc string, syncedAt time.Time) string {
	return fmt.Sprintf(`{"servers":%s,"synced_at":%q}`, doc, syncedAt.UTC().Format(time.RFC3339))
}

func (f *fakeSM) count(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[id]
}

func (f *fakeSM) set(id, v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vals[id] = v
}

func (f *fakeSM) fail(id string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[id] = err
}

const testToken = "lgt_alice_" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func tokenSecret(tok string, prevUntil *time.Time) string {
	b, _ := json.Marshal(map[string]any{"token": tok, "prev_valid_until": prevUntil})
	return string(b)
}

type env struct {
	sm       *fakeSM
	gate     *Gate
	front    *httptest.Server
	upstream *httptest.Server
	seen     chan *http.Request
}

func newEnv(t *testing.T, client map[string]any, upstream http.HandlerFunc) *env {
	t.Helper()
	e := &env{seen: make(chan *http.Request, 16)}
	e.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case e.seen <- r.Clone(context.Background()):
		default:
		}
		upstream(w, r)
	}))
	t.Cleanup(e.upstream.Close)
	c := map[string]any{"iam_user": "alice.jones", "peers": []string{"127.0.0.1"},
		"providers": map[string]any{"openai": map[string]any{}, "openrouter": map[string]any{}}}
	for k, v := range client {
		c[k] = v
	}
	clients, _ := json.Marshal(map[string]any{"devs": map[string]any{"alice": c}})
	e.sm = &fakeSM{vals: map[string]string{
		"llm-gate/clients":               `{}`,
		"llm-gate/blocks":                `{"blocked":{}}`,
		"llm-gate/devmachines":           machines(`{"alice-dev":{"ipv4":"203.0.113.10"}}`, time.Now()),
		"llm-gate/tokens/alice":          tokenSecret(testToken, nil),
		"llm-gate/keys/openai/alice":     `{"key":"sk-real-1","sa_id":"svc_1","key_id":"key_1"}`,
		"llm-gate/keys/openrouter/alice": `{"key":"sk-or-real-1","hash":"h1"}`,
	}, errs: map[string]error{}}
	e.sm.vals["llm-gate/clients"] = string(clients)
	up, _ := url.Parse(e.upstream.URL)
	provs := defaultProviders()
	for _, p := range provs {
		p.upstream = up
	}
	e.gate = NewGate(e.sm, "llm-gate", provs, http.DefaultTransport.(*http.Transport).Clone())
	if err := e.gate.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.front = httptest.NewServer(e.gate)
	t.Cleanup(e.front.Close)
	return e
}

func okUpstream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Request-Id", "req_up")
	w.Header().Set("Set-Cookie", "__cf_bm=x")
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (e *env) do(t *testing.T, method, path, body, token string, hdr map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, e.front.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" && hdr["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func gateCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var v struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&v)
	return v.Error.Code
}

func TestParseToken(t *testing.T) {
	cases := map[string]string{
		testToken:                              "alice",
		"lgt_dev-2_" + strings.Repeat("a", 64): "dev-2",
		"lgt_alice_" + strings.Repeat("g", 64): "",
		"lgt__" + strings.Repeat("a", 64):      "",
		"sk-proj-abc":                          "",
		"lgt_Alice_" + strings.Repeat("a", 64): "",
		"lgt_alice" + strings.Repeat("a", 64):  "",
	}
	for tok, want := range cases {
		got, ok := parseToken(tok)
		if (want == "") == ok || got != want {
			t.Errorf("parseToken(%q) = %q,%v want %q", tok, got, ok, want)
		}
	}
}

func TestInspectJSON(t *testing.T) {
	cases := []struct {
		body    string
		model   string
		bg, err bool
	}{
		{`{"model":"gpt-x","input":"hi"}`, "gpt-x", false, false},
		{`{"model":"gpt-x","background":false}`, "gpt-x", false, false},
		{`{"background":null}`, "", false, false},
		{`{"background":true}`, "", true, false},
		{`{"Background":"true"}`, "", true, false},
		{`{"background":false,"background":true}`, "", true, true},
		{`[1,2]`, "", false, true},
		{`{"a":1} {"background":true}`, "", false, true},
		{`not json`, "", false, true},
	}
	for _, c := range cases {
		m, bg, err := inspectJSON([]byte(c.body))
		if (err != nil) != c.err || (c.err == false && (bg != c.bg || m != c.model)) || (c.err && c.bg && !bg) {
			t.Errorf("inspectJSON(%s) = %q,%v,%v", c.body, m, bg, err)
		}
	}
}

func TestHappyPathInjectsKeyAndStripsHeaders(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	resp := e.do(t, "POST", "/openai/v1/chat/completions?x=1", `{"model":"gpt-x"}`, testToken, map[string]string{
		"OpenAI-Organization": "org-evil", "OpenAI-Project": "proj_evil", "Cookie": "a=b", "X-Forwarded-For": "1.2.3.4",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Error("Set-Cookie leaked to client")
	}
	r := <-e.seen
	if got := r.Header.Get("Authorization"); got != "Bearer sk-real-1" {
		t.Errorf("upstream auth %q", got)
	}
	for _, h := range []string{"OpenAI-Organization", "OpenAI-Project", "Cookie", "X-Forwarded-For"} {
		if r.Header.Get(h) != "" {
			t.Errorf("header %s forwarded", h)
		}
	}
	if r.URL.Path != "/v1/chat/completions" || r.URL.RawQuery != "x=1" {
		t.Errorf("upstream url %s", r.URL)
	}
}

func TestAuthAndPeerBinding(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", "", nil)); c != "gate_invalid_token" {
		t.Errorf("no token: %s", c)
	}
	bad := testToken[:len(testToken)-1] + "0"
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", bad, nil)); c != "gate_invalid_token" {
		t.Errorf("bad secret: %s", c)
	}
	other := "lgt_bob_" + strings.Repeat("a", 64)
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", other, nil)); c != "gate_invalid_token" {
		t.Errorf("unknown dev: %s", c)
	}

	e2 := newEnv(t, map[string]any{"peers": []string{"100.64.0.9"}}, okUpstream)
	if c := gateCode(t, e2.do(t, "GET", "/openai/v1/models", "", testToken, map[string]string{"X-Forwarded-For": "100.64.0.9"})); c != "gate_peer_denied" {
		t.Errorf("foreign peer: %s", c)
	}
	e3 := newEnv(t, map[string]any{"peers": []string{}}, okUpstream)
	if c := gateCode(t, e3.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_peer_denied" {
		t.Errorf("empty peers: %s", c)
	}
	e4 := newEnv(t, map[string]any{"disabled": true}, okUpstream)
	if c := gateCode(t, e4.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_disabled" {
		t.Errorf("disabled: %s", c)
	}
}

func TestRouteAllowlist(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1000}, okUpstream)
	denied := []struct{ m, p string }{
		{"POST", "/openai/v1/files/file-1"}, {"GET", "/openai/v1/batches/b1/x"}, {"DELETE", "/openai/v1/batches/b1"},
		{"GET", "/openai/v1/files/a/b/content"}, {"PUT", "/openai/v1/files/file-1"}, {"GET", "/openai/v1/responses/resp_1"},
		{"POST", "/openai/v1/realtime/client_secrets"}, {"POST", "/openai/v1/fine_tuning/jobs"}, {"GET", "/openai/v1/organization/projects"},
		{"DELETE", "/openai/v1/models/ft-x"}, {"GET", "/openai/v1/models/a/b"}, {"POST", "/openai/v1/vector_stores"}, {"POST", "/openai/v1/uploads"},
		{"POST", "/openai/v1/realtime/calls"}, {"POST", "/openai/v1/conversations"}, {"POST", "/openai/v1/containers"},
	}
	for _, d := range denied {
		if c := gateCode(t, e.do(t, d.m, d.p, "", testToken, nil)); c != "gate_route_denied" {
			t.Errorf("%s %s: %s", d.m, d.p, c)
		}
	}
	for _, p := range []string{"/openai/v1/../v1/files", "/v1%2Ffiles", "//v1/models", "/openai/v1/models/"} {
		req, _ := http.NewRequest("GET", e.front.URL+"/", nil)
		req.URL.Opaque = p
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d", p, resp.StatusCode)
		}
		resp.Body.Close()
	}
	if s := e.do(t, "GET", "/openai/v1/models/gpt-x", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("model get: %d", s)
	}
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/realtime", "", testToken, nil)); c != "gate_bad_request" {
		t.Errorf("realtime without upgrade: %s", c)
	}
}

func TestBackgroundDenied(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1000}, okUpstream)
	if c := gateCode(t, e.do(t, "POST", "/openai/v1/responses", `{"model":"m","background":true}`, testToken, nil)); c != "gate_background_denied" {
		t.Errorf("background: %s", c)
	}
	if c := gateCode(t, e.do(t, "POST", "/openai/v1/responses", `{"background":false,"background":true}`, testToken, nil)); c != "gate_bad_request" {
		t.Errorf("dup background: %s", c)
	}
	if c := gateCode(t, e.do(t, "POST", "/openai/v1/responses", `{"background":true}`, testToken, map[string]string{"Content-Type": "text/plain"})); c != "gate_background_denied" {
		t.Errorf("background with text/plain: %s", c)
	}
	if c := gateCode(t, e.do(t, "POST", "/openai/v1/responses", "--x\r\n", testToken, map[string]string{"Content-Type": "multipart/form-data; boundary=x"})); c != "gate_bad_request" {
		t.Errorf("multipart on responses: %s", c)
	}
	if s := e.do(t, "POST", "/openai/v1/responses", `{"model":"m","input":"hi"}`, testToken, nil).StatusCode; s != 200 {
		t.Errorf("normal responses: %d", s)
	}
}

func TestBodyLimit(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	big := `{"x":"` + strings.Repeat("a", maxJSONBody) + `"}`
	if c := gateCode(t, e.do(t, "POST", "/openai/v1/embeddings", big, testToken, nil)); c != "gate_body_too_large" {
		t.Errorf("big body: %s", c)
	}
}

func TestBlocks(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1000}, okUpstream)
	e.sm.set("llm-gate/blocks", fmt.Sprintf(`{"blocked":{"alice":{"reason":"daily budget","until":%q}}}`, time.Now().Add(time.Hour).Format(time.RFC3339)))
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_blocked" {
		t.Errorf("blocked: %s", c)
	}
	e.sm.fail("llm-gate/blocks", errors.New("throttled"))
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_blocked" {
		t.Errorf("block must survive blocks read failure: %s", c)
	}
	e.sm.fail("llm-gate/blocks", nil)
	e.sm.set("llm-gate/blocks", fmt.Sprintf(`{"blocked":{"alice":{"reason":"x","until":%q}}}`, time.Now().Add(-time.Minute).Format(time.RFC3339)))
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("expired block: %d", s)
	}
}

func TestRateAndConcurrency(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1}, okUpstream)
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Fatalf("first: %d", s)
	}
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_rate" {
		t.Errorf("second: %s", c)
	}

	release := make(chan struct{})
	e2 := newEnv(t, map[string]any{"rpm": 1000, "concurrency": 1}, func(w http.ResponseWriter, r *http.Request) {
		<-release
		okUpstream(w, r)
	})
	done := make(chan int)
	go func() {
		req, _ := http.NewRequest("GET", e2.front.URL+"/openai/v1/models", nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	<-e2.seen
	if c := gateCode(t, e2.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_concurrency" {
		t.Errorf("concurrent: %s", c)
	}
	close(release)
	if s := <-done; s != 200 {
		t.Errorf("held request: %d", s)
	}
}

func TestSSEStreamsIncrementally(t *testing.T) {
	step := make(chan struct{})
	e := newEnv(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-step
		_, _ = io.WriteString(w, "data: two\n\n")
	})
	resp := e.do(t, "POST", "/openai/v1/chat/completions", `{"model":"m","stream":true}`, testToken, nil)
	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil || line != "data: one\n" {
		t.Fatalf("first event %q %v", line, err)
	}
	close(step)
	rest, _ := io.ReadAll(br)
	if !strings.Contains(string(rest), "data: two") {
		t.Errorf("second event missing: %q", rest)
	}
}

func TestWebSocketUpgradePassthrough(t *testing.T) {
	e := newEnv(t, nil, func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = brw.Flush()
		buf := make([]byte, 5)
		if _, err := io.ReadFull(brw, buf); err == nil {
			_, _ = conn.Write(append([]byte("echo:"), buf...))
		}
	})
	u, _ := url.Parse(e.front.URL)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET /openai/v1/realtime?model=gpt-rt HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Protocol: realtime, openai-insecure-api-key.sk-leak\r\nAuthorization: Bearer %s\r\n\r\n", u.Host, testToken)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	r := <-e.seen
	if r.Header.Get("Authorization") != "Bearer sk-real-1" || r.Header.Get("Sec-Websocket-Protocol") != "" || r.URL.RawQuery != "model=gpt-rt" {
		t.Errorf("upstream ws request: auth=%q proto=%q q=%q", r.Header.Get("Authorization"), r.Header.Get("Sec-Websocket-Protocol"), r.URL.RawQuery)
	}
	_, _ = conn.Write([]byte("hello"))
	got := make([]byte, 10)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "echo:hello" {
		t.Errorf("echo %q %v", got, err)
	}
}

func TestKeyRefreshAfterUpstream401(t *testing.T) {
	var mu sync.Mutex
	valid := "sk-real-2"
	e := newEnv(t, map[string]any{"rpm": 1000}, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+valid {
			w.WriteHeader(401)
			return
		}
		okUpstream(w, r)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.gate.refreshLoop(ctx, time.Hour)
	e.sm.set("llm-gate/keys/openai/alice", `{"key":"sk-real-2"}`)
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 401 {
		t.Fatalf("stale key should 401 first, got %d", s)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode == 200 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("gate did not pick up rotated key after 401")
}

func TestRefreshKeepsLastGoodKey(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	e.sm.fail("llm-gate/keys/openai/alice", errors.New("throttled"))
	if err := e.gate.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k := e.gate.snap.Load().devs["alice"].keys["openai"]; k != "sk-real-1" {
		t.Errorf("key lost on transient error: %q", k)
	}
	e.sm.fail("llm-gate/clients", errors.New("down"))
	if err := e.gate.refresh(context.Background()); err == nil {
		t.Error("clients failure must surface")
	}
	if e.gate.snap.Load().devs["alice"] == nil {
		t.Error("snapshot dropped on clients failure")
	}
}

func TestRemovedDevDropped(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	e.sm.set("llm-gate/clients", `{"devs":{}}`)
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_invalid_token" {
		t.Errorf("removed dev: %s", c)
	}
	if e.gate.limits.get("alice") != nil {
		t.Error("limits not cleaned")
	}
}

func TestOpenRouterRoutesAndDecisions(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1000}, okUpstream)
	resp := e.do(t, "POST", "/openrouter/api/alpha/decisions", `{"model":"acme/decision-1"}`, testToken, map[string]string{"HTTP-Referer": "https://x"})
	if resp.StatusCode != 200 {
		t.Fatalf("decisions: %d", resp.StatusCode)
	}
	r := <-e.seen
	if r.URL.Path != "/api/alpha/decisions" || r.Header.Get("Authorization") != "Bearer sk-or-real-1" || r.Header.Get("HTTP-Referer") != "https://x" {
		t.Errorf("openrouter upstream: path=%s auth=%q", r.URL.Path, r.Header.Get("Authorization"))
	}
	for _, p := range []string{"/openrouter/api/v1/chat/completions", "/openrouter/api/v1/systemone"} {
		if s := e.do(t, "POST", p, `{"model":"m"}`, testToken, nil).StatusCode; s != 200 {
			t.Errorf("%s: %d", p, s)
		}
	}
	for _, p := range []string{"/openrouter/api/v1/key", "/openrouter/api/v1/models", "/openrouter/api/v1/models/acme/decision-1/endpoints"} {
		if s := e.do(t, "GET", p, "", testToken, nil).StatusCode; s != 200 {
			t.Errorf("GET %s: %d", p, s)
		}
	}
	denied := []struct{ m, p string }{
		{"GET", "/openrouter/api/v1/keys"}, {"POST", "/openrouter/api/v1/keys"}, {"DELETE", "/openrouter/api/v1/keys/h1"},
		{"GET", "/openrouter/api/v1/credits"}, {"GET", "/openrouter/api/v1/activity"}, {"GET", "/openrouter/api/v1/generation"},
		{"POST", "/openrouter/v1/chat/completions"}, {"POST", "/anthropic/v1/messages"}, {"GET", "/healthz/x"},
	}
	for _, d := range denied {
		if c := gateCode(t, e.do(t, d.m, d.p, "", testToken, nil)); c != "gate_route_denied" {
			t.Errorf("%s %s: %s", d.m, d.p, c)
		}
	}
	if c := gateCode(t, e.do(t, "POST", "/openrouter/api/v1/responses", `{"background":true}`, testToken, nil)); c != "gate_background_denied" {
		t.Errorf("openrouter background: %s", c)
	}
}

func TestProviderGrantAndScopedBlocks(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1000, "providers": map[string]any{"openai": map[string]any{}}}, okUpstream)
	if c := gateCode(t, e.do(t, "GET", "/openrouter/api/v1/models", "", testToken, nil)); c != "gate_provider_denied" {
		t.Errorf("ungranted provider: %s", c)
	}

	e2 := newEnv(t, map[string]any{"rpm": 1000}, okUpstream)
	until := time.Now().Add(time.Hour).Format(time.RFC3339)
	e2.sm.set("llm-gate/blocks", fmt.Sprintf(`{"blocked":{"alice:openai":{"reason":"daily budget","until":%q}}}`, until))
	_ = e2.gate.refresh(context.Background())
	if c := gateCode(t, e2.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_blocked" {
		t.Errorf("openai scoped block: %s", c)
	}
	if s := e2.do(t, "GET", "/openrouter/api/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("openrouter must stay open under an openai-only block: %d", s)
	}
	e2.sm.set("llm-gate/blocks", fmt.Sprintf(`{"blocked":{"alice":{"reason":"manual","until":%q}}}`, until))
	_ = e2.gate.refresh(context.Background())
	if c := gateCode(t, e2.do(t, "GET", "/openrouter/api/v1/models", "", testToken, nil)); c != "gate_blocked" {
		t.Errorf("developer-wide block: %s", c)
	}
}

func TestTokenInXApiKeyIsAcceptedAndStripped(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	req, _ := http.NewRequest("GET", e.front.URL+"/openai/v1/models", nil)
	req.Header.Set("X-Api-Key", testToken)
	req.Header.Set("X-Goog-Api-Key", "leak")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	r := <-e.seen
	if r.Header.Get("X-Api-Key") != "" || r.Header.Get("X-Goog-Api-Key") != "" || r.Header.Get("Authorization") != "Bearer sk-real-1" {
		t.Errorf("credential headers not normalized")
	}
}

const rotatedToken = "lgt_alice_" + "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

func TestTokenRotationGraceAndRecheck(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1000}, okUpstream)
	grace := time.Now().Add(time.Hour)
	e.sm.set("llm-gate/tokens/alice", tokenSecret(rotatedToken, &grace))
	e.sm.set("llm-gate/tokens/alice@AWSPREVIOUS", tokenSecret(testToken, nil))

	// The new token works before the periodic refresh, via the per-developer recheck.
	if s := e.do(t, "GET", "/openai/v1/models", "", rotatedToken, nil).StatusCode; s != 200 {
		t.Fatalf("rotated token before refresh: %d", s)
	}
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("previous token inside grace: %d", s)
	}
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("previous token inside grace after refresh: %d", s)
	}

	// A second rotation seconds later (incident reissue) also works right away.
	second := "lgt_alice_" + strings.Repeat("2", 64)
	e.sm.set("llm-gate/tokens/alice", tokenSecret(second, &grace))
	e.sm.set("llm-gate/tokens/alice@AWSPREVIOUS", tokenSecret(rotatedToken, nil))
	if s := e.do(t, "GET", "/openai/v1/models", "", second, nil).StatusCode; s != 200 {
		t.Errorf("second quick rotation: %d", s)
	}
	e.sm.set("llm-gate/tokens/alice", tokenSecret(rotatedToken, &grace))
	e.sm.set("llm-gate/tokens/alice@AWSPREVIOUS", tokenSecret(testToken, nil))
	_ = e.gate.refresh(context.Background())

	// Grace runs out while the snapshot still holds the previous hash.
	e.gate.now = func() time.Time { return grace.Add(time.Second) }
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_invalid_token" {
		t.Errorf("previous token after grace: %s", c)
	}

	// Incident reissue: no grace, the old token dies at the next refresh.
	e.gate.now = time.Now
	past := time.Now().Add(-time.Second)
	third := "lgt_alice_" + strings.Repeat("1", 64)
	e.sm.set("llm-gate/tokens/alice", tokenSecret(third, &past))
	e.sm.set("llm-gate/tokens/alice@AWSPREVIOUS", tokenSecret(rotatedToken, &grace))
	prevReads := e.sm.count("llm-gate/tokens/alice@AWSPREVIOUS")
	_ = e.gate.refresh(context.Background())
	if e.sm.count("llm-gate/tokens/alice@AWSPREVIOUS") != prevReads {
		t.Error("previous version read although its grace is over")
	}
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", rotatedToken, nil)); c != "gate_invalid_token" {
		t.Errorf("reissued-away token: %s", c)
	}
	if s := e.do(t, "GET", "/openai/v1/models", "", third, nil).StatusCode; s != 200 {
		t.Errorf("reissued token: %d", s)
	}
}

func TestTokenRecheckIsRateLimitedAndNeedsBoundSource(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	base := e.sm.count("llm-gate/tokens/alice")
	wrong := "lgt_alice_" + strings.Repeat("e", 64)
	for range tokenRecheckBurst + 3 {
		if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", wrong, nil)); c != "gate_invalid_token" {
			t.Fatalf("wrong token: %s", c)
		}
	}
	if n := e.sm.count("llm-gate/tokens/alice") - base; n != tokenRecheckBurst {
		t.Errorf("recheck reads = %d, want %d", n, tokenRecheckBurst)
	}

	e2 := newEnv(t, map[string]any{"peers": []string{"100.64.0.9"}}, okUpstream)
	base = e2.sm.count("llm-gate/tokens/alice")
	if c := gateCode(t, e2.do(t, "GET", "/openai/v1/models", "", wrong, nil)); c != "gate_peer_denied" {
		t.Errorf("unbound source: %s", c)
	}
	if n := e2.sm.count("llm-gate/tokens/alice") - base; n != 0 {
		t.Errorf("unbound source triggered %d secret reads", n)
	}
}

func TestTokenSecretMustMatchDeveloper(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	bob := "lgt_bob_" + strings.Repeat("a", 64)
	e.sm.set("llm-gate/tokens/alice", tokenSecret(bob, nil))
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_invalid_token" {
		t.Errorf("old token after foreign secret: %s", c)
	}
	if n := len(e.gate.snap.Load().devs["alice"].tok.hashes); n != 0 {
		t.Errorf("foreign token accepted into alice's hashes: %d", n)
	}
}

func TestTokenReadFailureKeepsLastGood(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	e.sm.fail("llm-gate/tokens/alice", errors.New("throttled"))
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("token lost on transient error: %d", s)
	}
}

func TestHcloudAddressBinding(t *testing.T) {
	e := newEnv(t, map[string]any{"peers": []string{}, "hcloud": []string{"alice-dev"}}, okUpstream)
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_peer_denied" {
		t.Errorf("request from a non-machine address: %s", c)
	}
	machine := netip.MustParseAddr("203.0.113.10")
	if !e.gate.publicAllowed(machine) || e.gate.publicAllowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("public allow set wrong")
	}
	if !e.gate.snap.Load().devs["alice"].allows(machine) {
		t.Error("dev machine address not bound to developer")
	}

	e.sm.set("llm-gate/devmachines", machines(`{"alice-dev":{"ipv4":"127.0.0.1"}}`, time.Now()))
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("request from dev machine: %d", s)
	}
	if e.gate.publicAllowed(machine) {
		t.Error("stale machine address still admitted")
	}

	e.sm.fail("llm-gate/devmachines", errors.New("throttled"))
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("machine binding lost on transient error: %d", s)
	}

	e.sm.fail("llm-gate/devmachines", nil)
	e.sm.set("llm-gate/clients", `{"devs":{"alice":{"peers":[],"hcloud":["other-dev"],"providers":{"openai":{}}}}}`)
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_peer_denied" {
		t.Errorf("unmapped server: %s", c)
	}
}

func TestAllowListenerDropsUnboundSources(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	allowed := false
	al := allowListener{Listener: ln, allow: func(netip.Addr) bool { mu.Lock(); defer mu.Unlock(); return allowed }}
	t.Cleanup(func() { al.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := al.Accept(); err == nil {
			accepted <- c
		}
	}()
	c1, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil {
		t.Error("refused connection is still open")
	}
	mu.Lock()
	allowed = true
	mu.Unlock()
	c2, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Error("allowed connection not accepted")
	}
}

func writeSelfSigned(t *testing.T, dir, cn string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{cn}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	_ = os.WriteFile(filepath.Join(dir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func TestCertReloader(t *testing.T) {
	dir := t.TempDir()
	cr := &certReloader{certPath: filepath.Join(dir, "fullchain.pem"), keyPath: filepath.Join(dir, "privkey.pem")}
	if _, err := cr.GetCertificate(nil); err == nil {
		t.Fatal("missing certificate must fail the handshake")
	}
	writeSelfSigned(t, dir, "one.test")
	c, err := cr.GetCertificate(nil)
	if err != nil || c.Leaf.Subject.CommonName != "one.test" {
		t.Fatalf("first load: %v", err)
	}
	time.Sleep(10 * time.Millisecond)
	_ = os.WriteFile(filepath.Join(dir, "privkey.pem"), []byte("garbage"), 0o600)
	writeSelfSigned(t, t.TempDir(), "unused")
	_ = os.Chtimes(cr.certPath, time.Now(), time.Now())
	if c, err := cr.GetCertificate(nil); err != nil || c.Leaf.Subject.CommonName != "one.test" {
		t.Errorf("broken renewal must keep serving the previous certificate: %v", err)
	}
	writeSelfSigned(t, dir, "two.test")
	_ = os.Chtimes(cr.certPath, time.Now().Add(time.Second), time.Now().Add(time.Second))
	if c, err := cr.GetCertificate(nil); err != nil || c.Leaf.Subject.CommonName != "two.test" {
		t.Errorf("renewed certificate not picked up: %v", err)
	}
}

func healthBody(t *testing.T, e *env) map[string]any {
	t.Helper()
	resp := e.do(t, "GET", "/healthz", "", "", nil)
	var v map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&v)
	return v
}

func TestTokenUnreadableTooLongFailsClosed(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	e.sm.fail("llm-gate/tokens/alice", errors.New("throttled"))
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Fatalf("short outage must keep the token: %d", s)
	}
	if v := healthBody(t, e); v["token_fallbacks"] != 1.0 {
		t.Errorf("health hides the fallback: %v", v)
	}
	start := time.Now()
	e.gate.now = func() time.Time { return start.Add(tokenStaleAfter + time.Minute) }
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_invalid_token" {
		t.Errorf("token cached past %s: %s", tokenStaleAfter, c)
	}
	if v := healthBody(t, e); v["devs_without_token"] != 1.0 {
		t.Errorf("health: %v", v)
	}
	e.gate.now = func() time.Time { return start.Add(3 * tokenStaleAfter) }
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_invalid_token" {
		t.Errorf("stale token came back: %s", c)
	}
	e.gate.now = time.Now
	e.sm.fail("llm-gate/tokens/alice", nil)
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Errorf("recovery: %d", s)
	}
}

func TestSlowRefreshCannotRestoreRevokedToken(t *testing.T) {
	e := newEnv(t, map[string]any{"rpm": 1000}, okUpstream)
	inRefresh, release := make(chan struct{}), make(chan struct{})
	e.sm.hook("llm-gate/tokens/alice", func(call int) {
		if call == 2 { // the first read after setup belongs to the refresh below
			close(inRefresh)
			<-release
		}
	})
	done := make(chan struct{})
	go func() {
		_ = e.gate.refresh(context.Background())
		close(done)
	}()
	<-inRefresh
	// Incident reissue while that refresh holds the old token.
	past := time.Now().Add(-time.Second)
	e.sm.set("llm-gate/tokens/alice", tokenSecret(rotatedToken, &past))
	if s := e.do(t, "GET", "/openai/v1/models", "", rotatedToken, nil).StatusCode; s != 200 {
		t.Fatalf("new token via recheck: %d", s)
	}
	close(release)
	<-done
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_invalid_token" {
		t.Errorf("slow refresh restored the revoked token: %s", c)
	}
	if s := e.do(t, "GET", "/openai/v1/models", "", rotatedToken, nil).StatusCode; s != 200 {
		t.Errorf("slow refresh dropped the new token: %d", s)
	}
}

func TestStaleDevMachinesSyncDisablesAddresses(t *testing.T) {
	e := newEnv(t, map[string]any{"peers": []string{}, "hcloud": []string{"alice-dev"}}, okUpstream)
	e.sm.set("llm-gate/devmachines", machines(`{"alice-dev":{"ipv4":"127.0.0.1"}}`, time.Now().Add(-2*time.Hour)))
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_peer_denied" {
		t.Errorf("stale machine address still bound: %s", c)
	}
	if e.gate.publicAllowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("stale machine address still admitted on the public listener")
	}

	e.sm.set("llm-gate/devmachines", machines(`{"alice-dev":{"ipv4":"127.0.0.1"}}`, time.Now()))
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Fatalf("fresh sync: %d", s)
	}
	// Reads keep failing: the cached mapping ages out too.
	e.sm.fail("llm-gate/devmachines", errors.New("throttled"))
	start := time.Now()
	e.gate.now = func() time.Time { return start.Add(2 * time.Hour) }
	_ = e.gate.refresh(context.Background())
	if e.gate.publicAllowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("cached mapping outlived the sync age limit")
	}
}

func netbirdPeers(groups string, at time.Time) string {
	return fmt.Sprintf(`{"groups":%s,"synced_at":%q}`, groups, at.UTC().Format(time.RFC3339))
}

func TestNetbirdGroupBinding(t *testing.T) {
	e := newEnv(t, map[string]any{"peers": []string{}, "hcloud": []string{}, "netbird_group": "alice-devices"}, okUpstream)
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_peer_denied" {
		t.Fatalf("no netbird-peers yet: %s", c)
	}
	e.sm.set("llm-gate/netbird-peers", netbirdPeers(`{"alice-devices":["127.0.0.1","bad"],"other":["10.0.0.1"]}`, time.Now()))
	_ = e.gate.refresh(context.Background())
	if s := e.do(t, "GET", "/openai/v1/models", "", testToken, nil).StatusCode; s != 200 {
		t.Fatalf("device in own NetBird group: %d", s)
	}
	if e.gate.publicAllowed(netip.MustParseAddr("127.0.0.1")) {
		t.Error("NetBird addresses must not open the public listener")
	}
	if v := healthBody(t, e); v["netbird_groups"] != 2.0 {
		t.Errorf("health: %v", v)
	}
	e.sm.set("llm-gate/netbird-peers", netbirdPeers(`{"other":["127.0.0.1"]}`, time.Now()))
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_peer_denied" {
		t.Errorf("address of another group: %s", c)
	}
	e.sm.set("llm-gate/netbird-peers", netbirdPeers(`{"alice-devices":["127.0.0.1"]}`, time.Now().Add(-2*time.Hour)))
	_ = e.gate.refresh(context.Background())
	if c := gateCode(t, e.do(t, "GET", "/openai/v1/models", "", testToken, nil)); c != "gate_peer_denied" {
		t.Errorf("stale NetBird sync must not bind: %s", c)
	}
}
