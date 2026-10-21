package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

const (
	maxJSONBody      = 16 << 20
	maxMultipartBody = 64 << 20
	maxRequestDur    = 30 * time.Minute
	globalInflight   = 128
	tokenPrefix      = "lgt_"
	tokenSecretHex   = 64
)

// Every header a client could use to carry a credential or steer the upstream account is dropped.
var stripRequestHeaders = []string{
	"Authorization", "X-Api-Key", "X-Goog-Api-Key", "Openai-Organization", "Openai-Project", "Cookie",
	"Proxy-Authorization", "X-Real-Ip", "Cf-Connecting-Ip", "True-Client-Ip",
}

type Gate struct {
	sm        SecretGetter
	prefix    string
	providers map[string]*provider
	snap      atomic.Pointer[snapshot]
	snapMu    sync.Mutex // serializes snapshot writers
	recheckMu sync.Mutex
	rechecked map[string]*rate.Limiter
	tokenGen  atomic.Uint64
	// Dev machine addresses are dropped when the rotator has not synced them for this long.
	machinesMaxAge time.Duration
	limits         *limitsTable
	inflight       chan struct{}
	kick           chan struct{}
	proxy          *httputil.ReverseProxy
	transport      http.RoundTripper
	owners         Owners // files/batches ownership; nil closes those routes
	now            func() time.Time
}

type ctxKey struct{}

type reqInfo struct {
	dev, provider, key, model, rest string
	upstream                        *provider
}

func NewGate(sm SecretGetter, prefix string, providers map[string]*provider, transport http.RoundTripper) *Gate {
	g := &Gate{
		sm:             sm,
		prefix:         prefix,
		providers:      providers,
		rechecked:      map[string]*rate.Limiter{},
		machinesMaxAge: time.Hour,
		limits:         &limitsTable{m: map[string]*devLimits{}},
		inflight:       make(chan struct{}, globalInflight),
		kick:           make(chan struct{}, 1),
		transport:      transport,
		now:            time.Now,
	}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			info := pr.In.Context().Value(ctxKey{}).(*reqInfo)
			pr.Out.URL.Path = info.rest
			pr.Out.URL.RawPath = ""
			pr.SetURL(info.upstream.upstream)
			pr.Out.Host = info.upstream.upstream.Host
			for _, h := range stripRequestHeaders {
				pr.Out.Header.Del(h)
			}
			if strings.Contains(strings.ToLower(pr.Out.Header.Get("Sec-Websocket-Protocol")), "openai-insecure-api-key") {
				pr.Out.Header.Del("Sec-Websocket-Protocol")
			}
			pr.Out.Header.Set("Authorization", "Bearer "+info.key)
		},
		FlushInterval: -1,
		Transport:     transport,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			if resp.StatusCode == http.StatusUnauthorized {
				select {
				case g.kick <- struct{}{}:
				default:
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				writeErr(w, http.StatusRequestEntityTooLarge, "gate_body_too_large", "request body too large")
				return
			}
			if errors.Is(err, context.DeadlineExceeded) {
				writeErr(w, http.StatusGatewayTimeout, "gate_timeout", "request exceeded gate time limit")
				return
			}
			if errors.Is(err, context.Canceled) {
				return
			}
			slog.Error("upstream error", "err", err)
			writeErr(w, http.StatusBadGateway, "gate_upstream_error", "upstream request failed")
		},
	}
	return g
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"message": "llm-gate: " + msg, "type": "gate_error", "code": code},
	})
}

// parseToken splits lgt_<dev>_<64 hex>.
func parseToken(tok string) (string, bool) {
	rest, ok := strings.CutPrefix(tok, tokenPrefix)
	if !ok || len(rest) < tokenSecretHex+2 {
		return "", false
	}
	secret := rest[len(rest)-tokenSecretHex:]
	if _, err := hex.DecodeString(secret); err != nil {
		return "", false
	}
	dev, ok := strings.CutSuffix(rest[:len(rest)-tokenSecretHex], "_")
	if !ok || !devNameRe.MatchString(dev) {
		return "", false
	}
	return dev, true
}

// clientToken accepts the gate token wherever provider SDKs put their key.
func clientToken(h http.Header) string {
	if v, ok := strings.CutPrefix(h.Get("Authorization"), "Bearer "); ok {
		return strings.TrimSpace(v)
	}
	if v := h.Get("X-Api-Key"); v != "" {
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(h.Get("X-Goog-Api-Key"))
}

func isWebSocketUpgrade(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := g.now()
	rw := &statusWriter{ResponseWriter: w}
	info := &reqInfo{}
	reason := ""
	defer func() {
		status := rw.status
		if status == 0 && isWebSocketUpgrade(r) && reason == "" {
			status = http.StatusSwitchingProtocols
		}
		slog.Info("req", "dev", info.dev, "provider", info.provider, "method", r.Method, "path", r.URL.Path,
			"model", info.model, "status", status, "bytes", rw.bytes, "dur_ms", time.Since(start).Milliseconds(),
			"upstream_req", rw.Header().Get("X-Request-Id"), "deny", reason, "peer", r.RemoteAddr)
	}()
	deny := func(status int, code, msg string) {
		reason = code
		writeErr(rw, status, code, msg)
	}

	if r.Method == http.MethodConnect || !strings.HasPrefix(r.RequestURI, "/") || r.URL.RawPath != "" ||
		path.Clean(r.URL.Path) != r.URL.Path {
		deny(http.StatusBadRequest, "gate_bad_request", "malformed request target")
		return
	}
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		g.health(rw)
		return
	}
	name, rest, ok := splitProvider(r.URL.Path)
	prov := g.providers[name]
	if !ok || prov == nil {
		deny(http.StatusNotFound, "gate_route_denied", "unknown provider; use /<provider>/... e.g. /openai/v1 or /openrouter/api/v1")
		return
	}
	info.provider, info.rest, info.upstream = name, rest, prov
	spec, ok := prov.route(r.Method, rest)
	if !ok {
		deny(http.StatusNotFound, "gate_route_denied", "endpoint is not allowed through the gate")
		return
	}
	if spec.ws != isWebSocketUpgrade(r) {
		deny(http.StatusBadRequest, "gate_bad_request", "websocket upgrade is allowed only on realtime endpoints")
		return
	}

	snap := g.snap.Load()
	if snap == nil {
		deny(http.StatusServiceUnavailable, "gate_not_ready", "configuration not loaded")
		return
	}
	tok := clientToken(r.Header)
	dev, ok := parseToken(tok)
	var e *devEntry
	if ok {
		e = snap.devs[dev]
	}
	if e == nil {
		deny(http.StatusUnauthorized, "gate_invalid_token", "invalid gate token")
		return
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !e.allows(peer.Addr()) {
		deny(http.StatusForbidden, "gate_peer_denied", "request source is not bound to this token")
		return
	}
	sum := sha256.Sum256([]byte(tok))
	if !e.accepts(sum, g.now()) {
		if e = g.recheckToken(r.Context(), dev, sum); e == nil {
			deny(http.StatusUnauthorized, "gate_invalid_token", "invalid gate token")
			return
		}
	}
	info.dev = dev
	if e.disabled {
		deny(http.StatusForbidden, "gate_disabled", "developer is disabled")
		return
	}
	key, granted := e.keys[name]
	if !granted {
		deny(http.StatusForbidden, "gate_provider_denied", "provider "+name+" is not enabled for this developer")
		return
	}
	now := g.now()
	for _, scope := range []string{"", name} {
		if b := e.blocks[scope]; b.active(now) {
			deny(http.StatusTooManyRequests, "gate_blocked", "blocked: "+b.Reason)
			return
		}
	}
	if key == "" {
		deny(http.StatusServiceUnavailable, "gate_no_key", "upstream key not issued yet")
		return
	}
	info.key = key

	select {
	case g.inflight <- struct{}{}:
		defer func() { <-g.inflight }()
	default:
		deny(http.StatusServiceUnavailable, "gate_busy", "gate is at capacity")
		return
	}
	lim := g.limits.get(dev)
	if lim == nil {
		deny(http.StatusServiceUnavailable, "gate_not_ready", "limits not loaded")
		return
	}
	select {
	case lim.sem <- struct{}{}:
		defer func() { <-lim.sem }()
	default:
		deny(http.StatusTooManyRequests, "gate_concurrency", "too many concurrent requests")
		return
	}
	if !lim.lim.Allow() {
		deny(http.StatusTooManyRequests, "gate_rate", "rate limit exceeded")
		return
	}

	if r.Method == http.MethodPost {
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			if !spec.multipart {
				deny(http.StatusUnsupportedMediaType, "gate_bad_request", "multipart not allowed here")
				return
			}
			limit := int64(maxMultipartBody)
			if spec.maxBody > 0 {
				limit = spec.maxBody
			}
			r.Body = http.MaxBytesReader(rw, r.Body, limit)
		} else {
			body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, maxJSONBody))
			if err != nil {
				deny(http.StatusRequestEntityTooLarge, "gate_body_too_large", "request body too large")
				return
			}
			model, background, err := inspectJSON(body)
			info.model = model
			if spec.noBackground {
				if err != nil {
					deny(http.StatusBadRequest, "gate_bad_request", "body must be a JSON object")
					return
				}
				if background {
					deny(http.StatusBadRequest, "gate_background_denied", "background mode is not allowed")
					return
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
		}
	} else {
		r.Body = http.NoBody
		r.ContentLength = 0
	}

	ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), ctxKey{}, info), maxRequestDur)
	defer cancel()
	if spec.obj != objNone && g.serveObject(ctx, rw, r, info, spec, deny) {
		return
	}
	g.proxy.ServeHTTP(rw, r.WithContext(ctx))
}

func (g *Gate) health(w http.ResponseWriter) {
	body, status, ok := g.healthBody()
	if !ok {
		writeErr(w, http.StatusServiceUnavailable, "gate_not_ready", "configuration not loaded")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// logHealth emits the /healthz fields as a log line so they reach CloudWatch with the request logs.
func (g *Gate) logHealth() {
	body, _, ok := g.healthBody()
	if !ok {
		return
	}
	args := []any{"inflight", len(g.inflight)}
	for _, k := range sortedKeys(body) {
		args = append(args, k, body[k])
	}
	slog.Info("health", args...)
}

// healthBody is shared by /healthz and the periodic "health" log line; ok is false before the first load.
func (g *Gate) healthBody() (body map[string]any, status int, ok bool) {
	snap := g.snap.Load()
	if snap == nil {
		return nil, http.StatusServiceUnavailable, false
	}
	now := g.now()
	age := now.Sub(snap.loadedAt)
	status = http.StatusOK
	if age > 10*time.Minute {
		status = http.StatusServiceUnavailable
	}
	fallbacks, rejected := 0, 0
	for _, e := range snap.devs {
		if e.tok.fallback {
			fallbacks++
		}
		if len(e.tok.hashes) == 0 {
			rejected++
		}
	}
	body = map[string]any{"devs": len(snap.devs), "config_age_s": int(age.Seconds()),
		"token_fallbacks": fallbacks, "devs_without_token": rejected, "dev_machines": len(snap.servers)}
	if !snap.serversAt.IsZero() {
		body["devmachines_age_s"] = int(now.Sub(snap.serversAt).Seconds())
	}
	body["netbird_groups"] = len(snap.netbird)
	if !snap.netbirdAt.IsZero() {
		body["netbird_age_s"] = int(now.Sub(snap.netbirdAt).Seconds())
	}
	return body, status, true
}

// inspectJSON scans top-level keys; duplicate "background" keys are rejected to avoid parser differentials.
func inspectJSON(body []byte) (model string, background bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	t, err := dec.Token()
	if err != nil {
		return "", false, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return "", false, errors.New("not an object")
	}
	seen := 0
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", false, err
		}
		key, _ := kt.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", false, err
		}
		switch strings.ToLower(key) {
		case "background":
			seen++
			if v := string(bytes.TrimSpace(raw)); v != "false" && v != "null" {
				background = true
			}
		case "model":
			_ = json.Unmarshal(raw, &model)
		}
	}
	if _, err := dec.Token(); err != nil {
		return "", false, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", false, errors.New("trailing data")
	}
	if seen > 1 {
		return model, true, errors.New("duplicate background")
	}
	return model, background, nil
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
