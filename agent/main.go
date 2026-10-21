// llm-gate-agent keeps a developer's current llm-gate token on disk.
//
// It reads llm-gate/tokens/<dev> from AWS Secrets Manager with the developer's own AWS credentials
// and rewrites <dir>/token and <dir>/env (mode 0600) whenever the token rotates.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

const (
	defaultRegion   = "us-east-1"
	defaultInterval = 15 * time.Minute
	minBackoff      = 30 * time.Second
	unitName        = "llm-gate-agent.service"
	binName         = "llm-gate-agent"
	exampleGate     = "https://llm-gate.example.com"
)

// Set at build time: -ldflags "-X main.version=<v> -X main.defaultGate=https://llm-gate.example.com".
var (
	version     = "dev"
	defaultGate = ""
)

var (
	devRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	emailRE   = regexp.MustCompile(`^[a-z0-9._+-]{1,64}@[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+$`)
	profileRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	regionRE  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	// Everything that lands in the env file or the systemd unit is limited to these characters,
	// so neither needs quoting and systemd never sees a % specifier.
	safeRE = regexp.MustCompile(`^[A-Za-z0-9_./:-]+$`)
)

type options struct {
	email, dev, profile, region, gate, dir string
	urls                                   bool
	interval                               time.Duration
}

type fetchFunc func(context.Context) (string, error)

const directoryID = "llm-gate/directory"

var (
	errNotRegistered = errors.New("this email is not registered in llm-gate")
	errWrongUser     = errors.New("these AWS credentials belong to another IAM user")
)

type dirEntry struct {
	Dev     string `json:"dev"`
	IAMUser string `json:"iam_user"`
}

const usageText = `llm-gate-agent keeps your current llm-gate token in ~/.config/llm-gate/{token,env}.

  llm-gate-agent install --email <work email> [--urls] [--profile <aws profile>]   set up a systemd user service
  llm-gate-agent once    --email <work email> [--urls] [--profile <aws profile>]   fetch the token once
  llm-gate-agent run     --email <work email> [...]          run in the foreground (the service does this)
  llm-gate-agent uninstall [--dir <dir>]                     stop the service, delete the token files
  llm-gate-agent version

Flags: --dev <llm-gate name> instead of --email; --urls also writes OPENAI_BASE_URL/OPENROUTER_BASE_URL
for --gate <url> (required with --urls unless the build sets a default); --interval (default 15m);
--dir (default ~/.config/llm-gate); --region (default ` + defaultRegion + `).
AWS credentials: your own IAM user, from ~/.aws (aws configure) or --profile.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "run":
		err = cmdRun(args)
	case "once":
		err = cmdOnce(args)
	case "install":
		err = cmdInstall(args)
	case "uninstall":
		err = cmdUninstall(args)
	case "version", "--version":
		fmt.Println(version)
	case "help", "-h", "--help":
		fmt.Print(usageText)
	default:
		fmt.Fprint(os.Stderr, usageText)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "llm-gate-agent:", err)
		os.Exit(1)
	}
}

func parseOptions(cmd string, args []string) (options, error) {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	var o options
	fs.StringVar(&o.email, "email", "", "your work email; the agent finds your llm-gate name by it")
	fs.StringVar(&o.dev, "dev", "", "your llm-gate name, instead of --email")
	fs.StringVar(&o.profile, "profile", "", "AWS profile of your IAM user (default: the AWS SDK default chain)")
	fs.StringVar(&o.region, "region", defaultRegion, "AWS region of the token secret")
	fs.StringVar(&o.gate, "gate", defaultGate, "gate URL written with --urls")
	fs.StringVar(&o.dir, "dir", "", "output directory (default ~/.config/llm-gate)")
	fs.BoolVar(&o.urls, "urls", false, "also write OPENAI_BASE_URL and OPENROUTER_BASE_URL")
	fs.DurationVar(&o.interval, "interval", defaultInterval, "how often to re-read the token (1m..6h)")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if fs.NArg() > 0 {
		return o, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	return o, o.normalize()
}

func (o *options) normalize() error {
	o.email = strings.ToLower(strings.TrimSpace(o.email))
	switch {
	case (o.email == "") == (o.dev == ""):
		return errors.New("pass your work email: --email you@example.com")
	case o.email != "" && !emailRE.MatchString(o.email):
		return fmt.Errorf("--email %q: expected an address like you@example.com", o.email)
	case o.dev != "" && !devRE.MatchString(o.dev):
		return errors.New("--dev: expected an llm-gate name, e.g. alice or bob-smith")
	}
	if o.profile != "" && !profileRE.MatchString(o.profile) {
		return fmt.Errorf("--profile %q: unexpected characters", o.profile)
	}
	if !regionRE.MatchString(o.region) {
		return fmt.Errorf("--region %q: expected an AWS region like us-east-1", o.region)
	}
	var err error
	switch {
	case o.gate != "":
		if o.gate, err = normalizeGate(o.gate); err != nil {
			return err
		}
	case o.urls:
		return fmt.Errorf("--urls needs the gate URL: --gate %s", exampleGate)
	}
	// The previous token stays valid for 24 h after a rotation, so 6 h leaves room for failures.
	if o.interval < time.Minute || o.interval > 6*time.Hour {
		return errors.New("--interval must be between 1m and 6h")
	}
	if o.dir, err = resolveDir(o.dir); err != nil {
		return err
	}
	return nil
}

func normalizeGate(s string) (string, error) {
	u, err := url.Parse(strings.TrimRight(s, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("--gate %q: expected a URL like %s", s, exampleGate)
	}
	out := u.Scheme + "://" + u.Host + u.EscapedPath()
	if !safeRE.MatchString(out) {
		return "", fmt.Errorf("--gate %q: unexpected characters", s)
	}
	return out, nil
}

func resolveDir(dir string) (string, error) {
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "llm-gate")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	if !safeRE.MatchString(dir) {
		return "", fmt.Errorf("--dir %q: use a path without spaces or special characters", dir)
	}
	return dir, nil
}

func newFetcher(ctx context.Context, o options) (fetchFunc, error) {
	loads := []func(*config.LoadOptions) error{
		config.WithRegion(o.region),
		// Dev machines are not EC2; Hetzner also answers on 169.254.169.254, so never ask it for credentials.
		config.WithEC2IMDSClientEnableState(imds.ClientDisabled),
	}
	if o.profile != "" {
		loads = append(loads, config.WithSharedConfigProfile(o.profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, loads...)
	if err != nil {
		return nil, fmt.Errorf("load AWS config: %w", err)
	}
	sm := secretsmanager.NewFromConfig(cfg)
	read := func(ctx context.Context, id string) (string, error) {
		out, err := sm.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(id)})
		if err != nil {
			return "", fmt.Errorf("read %s: %w", id, err)
		}
		return aws.ToString(out.SecretString), nil
	}
	return func(ctx context.Context) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		// The name is looked up on every refresh, so a renamed developer keeps working without reinstalling.
		e := dirEntry{Dev: o.dev}
		if o.email != "" {
			doc, err := read(ctx, directoryID)
			if err != nil {
				return "", err
			}
			if e, err = lookupDev(doc, o.email); err != nil {
				return "", err
			}
		}
		doc, err := read(ctx, "llm-gate/tokens/"+e.Dev)
		if err != nil {
			if e.IAMUser != "" && strings.Contains(err.Error(), "AccessDenied") {
				if id, ierr := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}); ierr == nil {
					if me := iamUserName(aws.ToString(id.Arn)); me != e.IAMUser {
						return "", fmt.Errorf("%w: %s is registered with IAM user %s, these are %s", errWrongUser, o.email, e.IAMUser, me)
					}
				}
			}
			return "", err
		}
		return parseToken(e.Dev, doc)
	}, nil
}

func lookupDev(doc, email string) (dirEntry, error) {
	var d struct {
		Devs map[string]dirEntry `json:"devs"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil {
		return dirEntry{}, errors.New("the llm-gate directory is not JSON")
	}
	e, ok := d.Devs[email]
	if !ok {
		return dirEntry{}, fmt.Errorf("%s: %w", email, errNotRegistered)
	}
	if !devRE.MatchString(e.Dev) {
		return dirEntry{}, fmt.Errorf("the llm-gate directory has a bad name for %s", email)
	}
	return e, nil
}

func iamUserName(arn string) string {
	if i := strings.LastIndex(arn, ":user/"); i >= 0 {
		return arn[i+len(":user/"):]
	}
	return arn
}

func (o options) who() string {
	if o.email != "" {
		return o.email
	}
	return o.dev
}

func parseToken(dev, doc string) (string, error) {
	var d struct {
		Token string `json:"token"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil {
		return "", errors.New("the token secret is not JSON")
	}
	if !regexp.MustCompile(`^lgt_` + regexp.QuoteMeta(dev) + `_[0-9a-f]{64}$`).MatchString(d.Token) {
		return "", errors.New("the token secret holds no valid token for this developer")
	}
	return d.Token, nil
}

func renderEnv(token string, o options) []byte {
	var b bytes.Buffer
	b.WriteString("# managed by llm-gate-agent, rewritten when the token rotates\n")
	fmt.Fprintf(&b, "OPENAI_API_KEY=%s\nOPENROUTER_API_KEY=%s\n", token, token)
	if o.urls {
		fmt.Fprintf(&b, "OPENAI_BASE_URL=%s/openai/v1\nOPENROUTER_BASE_URL=%s/openrouter/api/v1\n", o.gate, o.gate)
	}
	return b.Bytes()
}

func fingerprint(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:4])
}

// refresh fetches the token and rewrites the files only when their content changes.
// On any error the existing files stay as they are.
func refresh(ctx context.Context, o options, fetch fetchFunc) (changed bool, fp string, err error) {
	token, err := fetch(ctx)
	if err != nil {
		return false, "", err
	}
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return false, "", err
	}
	c1, err := writeIfChanged(filepath.Join(o.dir, "token"), []byte(token+"\n"), 0o600)
	if err != nil {
		return false, "", err
	}
	c2, err := writeIfChanged(filepath.Join(o.dir, "env"), renderEnv(token, o), 0o600)
	if err != nil {
		return false, "", err
	}
	return c1 || c2, fingerprint(token), nil
}

func writeIfChanged(path string, data []byte, mode os.FileMode) (changed bool, err error) {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
		return false, os.Chmod(path, mode)
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if err = f.Chmod(mode); err == nil {
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}

func runLoop(ctx context.Context, o options, fetch fetchFunc, wake <-chan os.Signal, log *slog.Logger) {
	backoff, first := minBackoff, true
	var failingSince time.Time
	for {
		changed, fp, err := refresh(ctx, o, fetch)
		if ctx.Err() != nil {
			return
		}
		wait := o.interval
		if err != nil {
			if failingSince.IsZero() {
				failingSince = time.Now()
			}
			log.Error("token refresh failed, keeping the current files", "err", err,
				"failing_for", time.Since(failingSince).Round(time.Second))
			wait, backoff = min(backoff, o.interval), min(backoff*2, o.interval)
		} else {
			if changed {
				log.Info("token updated", "fingerprint", fp, "dir", o.dir)
			} else if first {
				log.Info("token is current", "fingerprint", fp, "dir", o.dir)
			}
			first, failingSince, backoff = false, time.Time{}, minBackoff
		}
		t := time.NewTimer(time.Duration(float64(wait) * (0.9 + 0.2*rand.Float64())))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-wake:
			t.Stop()
			log.Info("refresh requested")
		case <-t.C:
		}
	}
}

func cmdRun(args []string) error {
	o, err := parseOptions("run", args)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	wake := make(chan os.Signal, 1)
	signal.Notify(wake, syscall.SIGHUP)
	fetch, err := newFetcher(ctx, o)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	log.Info("llm-gate-agent started", "version", version, "for", o.who(), "dir", o.dir, "interval", o.interval, "urls", o.urls)
	runLoop(ctx, o, fetch, wake, log)
	return nil
}

func cmdOnce(args []string) error {
	o, err := parseOptions("once", args)
	if err != nil {
		return err
	}
	fp, err := fetchOnce(o)
	if err != nil {
		return err
	}
	fmt.Printf("token written to %s/{token,env} (fingerprint %s)\n", o.dir, fp)
	return nil
}

func fetchOnce(o options) (string, error) {
	ctx := context.Background()
	fetch, err := newFetcher(ctx, o)
	if err == nil {
		_, fp, err2 := refresh(ctx, o, fetch)
		if err2 == nil {
			return fp, nil
		}
		err = err2
	}
	return "", fmt.Errorf("%w\n%s", err, hint(err, o))
}

func hint(err error, o options) string {
	s := err.Error()
	switch {
	case errors.Is(err, errNotRegistered):
		return "hint: check the address or ask the llm-gate admin to register it"
	case errors.Is(err, errWrongUser):
		return "hint: use the AWS credentials of your own IAM user (~/.aws or --profile)"
	case strings.Contains(s, directoryID) && strings.Contains(s, "AccessDenied"):
		return "hint: these AWS credentials are not a registered llm-gate developer's IAM user; use your own or ask the llm-gate admin"
	case strings.Contains(s, "AccessDenied"):
		return "hint: these AWS credentials may not read your token; use your own IAM user's credentials"
	case strings.Contains(s, "ResourceNotFound"):
		return "hint: no such llm-gate developer; ask the llm-gate admin"
	case strings.Contains(s, "credentials"), strings.Contains(s, "profile"):
		return "hint: put your IAM user's access key in ~/.aws/credentials (aws configure) or pass --profile"
	}
	return "hint: check network access to Secrets Manager and your AWS credentials"
}

func cmdInstall(args []string) error {
	o, err := parseOptions("install", args)
	if err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return errors.New("install supports Linux with systemd; elsewhere start `llm-gate-agent run` yourself")
	}
	envKeys, err := adoptServiceEnv(&o)
	if err != nil {
		return err
	}
	fp, err := fetchOnce(o)
	if err != nil {
		if envKeys {
			err = fmt.Errorf("%w\nnote: the service does not see AWS_ACCESS_KEY_ID from your shell; put the key in ~/.aws/credentials or pass --profile", err)
		}
		return err
	}
	bin, err := installBinary()
	if err != nil {
		return fmt.Errorf("install binary: %w", err)
	}
	unitDir, err := userUnitDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		return err
	}
	if _, err := writeIfChanged(filepath.Join(unitDir, unitName), renderUnit(bin, o), 0o644); err != nil {
		return err
	}
	for _, a := range [][]string{{"daemon-reload"}, {"enable", unitName}, {"restart", unitName}} {
		if err := systemctl(a...); err != nil {
			return err
		}
	}
	fmt.Printf(`llm-gate-agent `+version+` installed for %s (token fingerprint %s)
  files:    %[3]s/token  %[3]s/env   (re-read every %[4]s)
  service:  systemctl --user status llm-gate-agent      force a refresh: systemctl --user reload llm-gate-agent
use it:
  shell:    add to ~/.bashrc or ~/.zshrc:  [ -f %[3]s/env ] && { set -a; . %[3]s/env; set +a; }
  docker:   --env-file %[3]s/env
  systemd:  EnvironmentFile=%[3]s/env
A process reads the variables when it starts: restart long-running ones within 24 h after the token rotates (weekly).
`, o.who(), fp, o.dir, o.interval)
	if !o.urls && o.gate != "" {
		fmt.Printf("Base URLs are not written (add --urls): OPENAI_BASE_URL=%s/openai/v1  OPENROUTER_BASE_URL=%s/openrouter/api/v1\n", o.gate, o.gate)
	}
	if !lingerEnabled() {
		fmt.Println("WARNING: lingering is off, so the service stops when you log out. Ask an admin to run: sudo loginctl enable-linger " + currentUser())
	}
	return nil
}

// adoptServiceEnv makes this process resolve AWS credentials the way the systemd service will, so the
// check at install proves the service works: AWS_PROFILE becomes --profile, other AWS_* variables are dropped.
func adoptServiceEnv(o *options) (hadEnvKeys bool, err error) {
	if p := os.Getenv("AWS_PROFILE"); o.profile == "" && p != "" {
		if !profileRE.MatchString(p) {
			return false, fmt.Errorf("AWS_PROFILE %q: unexpected characters", p)
		}
		o.profile = p
	}
	hadEnvKeys = os.Getenv("AWS_ACCESS_KEY_ID") != ""
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "AWS_") {
			os.Unsetenv(k)
		}
	}
	return hadEnvKeys, nil
}

func renderUnit(bin string, o options) []byte {
	id := []string{"--dev", o.dev}
	if o.email != "" {
		id = []string{"--email", o.email}
	}
	args := append([]string{bin, "run"}, id...)
	args = append(args, "--region", o.region)
	if o.gate != "" {
		args = append(args, "--gate", o.gate)
	}
	args = append(args, "--interval", o.interval.String(), "--dir", o.dir)
	if o.profile != "" {
		args = append(args, "--profile", o.profile)
	}
	if o.urls {
		args = append(args, "--urls")
	}
	return []byte(fmt.Sprintf(`[Unit]
Description=llm-gate token agent (%s)

[Service]
ExecStart=%s
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=30
UMask=0077

[Install]
WantedBy=default.target
`, o.who(), strings.Join(args, " ")))
}

func installBinary() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dst := filepath.Join(home, ".local", "bin", binName)
	if !safeRE.MatchString(dst) {
		return "", fmt.Errorf("%q: unexpected characters in the home path", dst)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	if exe == dst {
		return dst, nil
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return "", err
	}
	_, err = writeIfChanged(dst, data, 0o755)
	return dst, err
}

func userUnitDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "systemd", "user"), nil
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", append([]string{"--user"}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl --user %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "$USER"
}

func lingerEnabled() bool {
	out, err := exec.Command("loginctl", "show-user", currentUser(), "--property=Linger", "--value").Output()
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	dirFlag := fs.String("dir", "", "token directory used at install (default ~/.config/llm-gate)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir, err := resolveDir(*dirFlag)
	if err != nil {
		return err
	}
	unitDir, err := userUnitDir()
	if err != nil {
		return err
	}
	unitPath := filepath.Join(unitDir, unitName)
	if _, err := os.Stat(unitPath); err == nil {
		// A daemon that keeps running would write the token files again, so remove nothing until it is stopped.
		if err := systemctl("disable", "--now", unitName); err != nil {
			return fmt.Errorf("could not stop the service, nothing removed: %w", err)
		}
		if out, _ := exec.Command("systemctl", "--user", "is-active", unitName).Output(); strings.TrimSpace(string(out)) == "active" {
			return errors.New("the service is still active, nothing removed")
		}
	}
	for _, p := range []string{unitPath, filepath.Join(dir, "token"), filepath.Join(dir, "env")} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	_ = os.Remove(dir)
	_ = systemctl("daemon-reload")
	if home, err := os.UserHomeDir(); err == nil {
		_ = os.Remove(filepath.Join(home, ".local", "bin", binName))
	}
	fmt.Println("llm-gate-agent removed: service stopped, token files deleted")
	return nil
}
