package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"regexp"
	"sort"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	defaultRPM         = 60
	defaultConcurrency = 4
	tokenRecheckEvery  = 10 * time.Second
	tokenRecheckBurst  = 3
	// A developer whose token secret has been unreadable this long is rejected instead of served from cache.
	tokenStaleAfter = 10 * time.Minute
)

var devNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// SecretGetter reads one version stage of a secret; stage "" means AWSCURRENT.
type SecretGetter interface {
	Get(ctx context.Context, id, stage string) (string, error)
}

type clientsDoc struct {
	Devs map[string]clientDoc `json:"devs"`
}

type clientDoc struct {
	IAMUser     string                     `json:"iam_user"`
	Peers       []string                   `json:"peers"`
	Hcloud      []string                   `json:"hcloud"`
	NetbirdGrp  string                     `json:"netbird_group"`
	RPM         int                        `json:"rpm"`
	Concurrency int                        `json:"concurrency"`
	Disabled    bool                       `json:"disabled"`
	Providers   map[string]json.RawMessage `json:"providers"`
}

type tokenDoc struct {
	Token          string     `json:"token"`
	PrevValidUntil *time.Time `json:"prev_valid_until"`
}

type devmachinesDoc struct {
	Servers map[string]struct {
		IPv4 string `json:"ipv4"`
	} `json:"servers"`
	SyncedAt time.Time `json:"synced_at"`
}

// netbirdDoc: peer IPv4s of the NetBird device groups bound to developers, synced by the rotator.
type netbirdDoc struct {
	Groups   map[string][]string `json:"groups"`
	SyncedAt time.Time           `json:"synced_at"`
}

type keyDoc struct {
	Key string `json:"key"`
}

type blocksDoc struct {
	Blocked map[string]block `json:"blocked"`
}

type block struct {
	Reason string    `json:"reason"`
	Until  time.Time `json:"until"`
}

func (b *block) active(now time.Time) bool {
	return b != nil && (b.Until.IsZero() || now.Before(b.Until))
}

type tokenHash struct {
	sum   [32]byte
	until time.Time // zero: valid while it is the current token
}

// tokenState is one read of a developer's token secret. gen orders reads by start time, so a slow refresh
// cannot overwrite what a later recheck published.
type tokenState struct {
	hashes   []tokenHash
	gen      uint64
	at       time.Time // start of the last successful read
	fallback bool      // last read failed; hashes are from the previous successful read
}

type devEntry struct {
	tok      tokenState
	addrs    map[netip.Addr]struct{} // NetBird peers and dev machine IPv4s
	keys     map[string]string       // provider -> upstream key; present = granted
	disabled bool
	blocks   map[string]*block // "" = whole developer, else provider name
}

func (e *devEntry) allows(a netip.Addr) bool {
	_, ok := e.addrs[a.Unmap()]
	return ok
}

func (e *devEntry) accepts(sum [32]byte, now time.Time) bool {
	ok := 0
	for _, h := range e.tok.hashes {
		if h.until.IsZero() || now.Before(h.until) {
			ok |= subtle.ConstantTimeCompare(sum[:], h.sum[:])
		}
	}
	return ok == 1
}

type snapshot struct {
	devs      map[string]*devEntry
	servers   map[string]netip.Addr   // hcloud server name -> IPv4
	serversAt time.Time               // synced_at of servers
	public    map[netip.Addr]struct{} // dev machine addresses admitted on the public listener
	netbird   map[string][]netip.Addr // NetBird group -> peer addresses
	netbirdAt time.Time
	loadedAt  time.Time
}

type devLimits struct {
	rpm, conc int
	lim       *rate.Limiter
	sem       chan struct{}
}

type limitsTable struct {
	mu sync.Mutex
	m  map[string]*devLimits
}

func (t *limitsTable) ensure(dev string, rpm, conc int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if l, ok := t.m[dev]; ok && l.rpm == rpm && l.conc == conc {
		return
	}
	burst := min(rpm, 10)
	t.m[dev] = &devLimits{
		rpm:  rpm,
		conc: conc,
		lim:  rate.NewLimiter(rate.Limit(float64(rpm)/60.0), burst),
		sem:  make(chan struct{}, conc),
	}
}

func (t *limitsTable) get(dev string) *devLimits {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[dev]
}

func (t *limitsTable) retain(keep map[string]*devEntry) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for dev := range t.m {
		if _, ok := keep[dev]; !ok {
			delete(t.m, dev)
		}
	}
}

func (g *Gate) refresh(ctx context.Context) error {
	raw, err := g.sm.Get(ctx, g.prefix+"/clients", "")
	if err != nil {
		return fmt.Errorf("clients: %w", err)
	}
	var cd clientsDoc
	if err := json.Unmarshal([]byte(raw), &cd); err != nil {
		return fmt.Errorf("clients: %w", err)
	}

	old := g.snap.Load()
	blocks, blocksErr := g.loadBlocks(ctx)
	if blocksErr != nil {
		slog.Warn("blocks unavailable, keeping previous", "err", blocksErr)
	}
	servers, serversAt, err := g.loadServers(ctx)
	if err != nil {
		slog.Warn("devmachines unavailable, keeping previous", "err", err)
		servers, serversAt = nil, time.Time{}
		if old != nil {
			servers, serversAt = old.servers, old.serversAt
		}
	}
	if len(servers) > 0 && g.now().Sub(serversAt) > g.machinesMaxAge {
		slog.Error("devmachines sync is stale, dev machine addresses disabled", "synced_at", serversAt)
		servers = nil
	}
	nbGroups, nbAt, err := g.loadNetbird(ctx)
	if err != nil {
		slog.Warn("netbird-peers unavailable, keeping previous", "err", err)
		nbGroups, nbAt = nil, time.Time{}
		if old != nil {
			nbGroups, nbAt = old.netbird, old.netbirdAt
		}
	}
	if len(nbGroups) > 0 && g.now().Sub(nbAt) > g.machinesMaxAge {
		slog.Error("netbird-peers sync is stale, NetBird group addresses disabled", "synced_at", nbAt)
		nbGroups = nil
	}

	devs := make(map[string]*devEntry, len(cd.Devs))
	public := map[netip.Addr]struct{}{}
	for dev, c := range cd.Devs {
		e, err := parseClient(dev, c)
		if err != nil {
			slog.Error("skipping client", "dev", dev, "err", err)
			continue
		}
		var prev *devEntry
		if old != nil {
			prev = old.devs[dev]
		}
		for _, name := range c.Hcloud {
			a, ok := servers[name]
			if !ok {
				slog.Warn("hcloud server not in devmachines", "dev", dev, "server", name)
				continue
			}
			e.addrs[a] = struct{}{}
			public[a] = struct{}{}
		}
		if c.NetbirdGrp != "" {
			for _, a := range nbGroups[c.NetbirdGrp] {
				e.addrs[a] = struct{}{}
			}
		}
		e.tok, err = g.loadTokenState(ctx, dev)
		if err != nil {
			if prev != nil && !prev.tok.at.IsZero() && g.now().Sub(prev.tok.at) < tokenStaleAfter {
				slog.Warn("token unavailable, keeping previous", "dev", dev, "err", err)
				e.tok = prev.tok
				e.tok.fallback = true
			} else {
				slog.Error("token unavailable too long, rejecting developer", "dev", dev, "err", err)
			}
		}
		if blocksErr == nil {
			for _, scope := range append([]string{""}, sortedKeys(c.Providers)...) {
				id := dev
				if scope != "" {
					id = dev + ":" + scope
				}
				if b, ok := blocks[id]; ok {
					e.blocks[scope] = &b
				}
			}
		} else if prev != nil {
			e.blocks = prev.blocks
		}
		for name := range c.Providers {
			if _, known := g.providers[name]; !known {
				slog.Warn("unknown provider in clients", "dev", dev, "provider", name)
				continue
			}
			e.keys[name] = ""
			if e.disabled {
				continue
			}
			key, err := g.loadKey(ctx, name, dev)
			if err != nil {
				slog.Warn("key unavailable", "dev", dev, "provider", name, "err", err)
				if prev != nil {
					key = prev.keys[name]
				}
			}
			e.keys[name] = key
		}
		devs[dev] = e
		rpm, conc := c.RPM, c.Concurrency
		if rpm <= 0 {
			rpm = defaultRPM
		}
		if conc <= 0 {
			conc = defaultConcurrency
		}
		g.limits.ensure(dev, rpm, conc)
	}
	g.limits.retain(devs)
	g.snapMu.Lock()
	defer g.snapMu.Unlock()
	if cur := g.snap.Load(); cur != nil {
		for dev, e := range devs {
			if c := cur.devs[dev]; c != nil && c.tok.gen > e.tok.gen {
				e.tok = c.tok
			}
		}
	}
	g.snap.Store(&snapshot{devs: devs, servers: servers, serversAt: serversAt, public: public,
		netbird: nbGroups, netbirdAt: nbAt, loadedAt: g.now()})
	return nil
}

func parseClient(dev string, c clientDoc) (*devEntry, error) {
	if !devNameRe.MatchString(dev) {
		return nil, errors.New("bad dev name")
	}
	e := &devEntry{addrs: make(map[netip.Addr]struct{}, len(c.Peers)), disabled: c.Disabled,
		keys: map[string]string{}, blocks: map[string]*block{}}
	for _, p := range c.Peers {
		a, err := netip.ParseAddr(p)
		if err != nil {
			return nil, fmt.Errorf("bad peer %q", p)
		}
		e.addrs[a.Unmap()] = struct{}{}
	}
	return e, nil
}

func (g *Gate) loadTokenState(ctx context.Context, dev string) (tokenState, error) {
	st := tokenState{gen: g.tokenGen.Add(1), at: g.now()}
	var err error
	st.hashes, err = g.loadTokens(ctx, dev)
	if err != nil {
		st.hashes, st.at = nil, time.Time{}
	}
	return st, err
}

// loadTokens returns the hashes a developer may present: the current token, plus the previous one
// until the current version's prev_valid_until (the rotation grace window).
func (g *Gate) loadTokens(ctx context.Context, dev string) ([]tokenHash, error) {
	id := g.prefix + "/tokens/" + dev
	cur, err := g.readToken(ctx, id, "")
	if err != nil {
		return nil, err
	}
	var out []tokenHash
	if h, ok := hashFor(dev, cur.Token); ok {
		out = append(out, tokenHash{sum: h})
	}
	if cur.PrevValidUntil == nil || !g.now().Before(*cur.PrevValidUntil) {
		return out, nil
	}
	prev, err := g.readToken(ctx, id, "AWSPREVIOUS")
	if err != nil {
		slog.Debug("no previous token", "dev", dev, "err", err)
		return out, nil
	}
	if h, ok := hashFor(dev, prev.Token); ok {
		out = append(out, tokenHash{sum: h, until: *cur.PrevValidUntil})
	}
	return out, nil
}

func (g *Gate) readToken(ctx context.Context, id, stage string) (tokenDoc, error) {
	var td tokenDoc
	raw, err := g.sm.Get(ctx, id, stage)
	if err != nil {
		return td, err
	}
	return td, json.Unmarshal([]byte(raw), &td)
}

func hashFor(dev, tok string) ([32]byte, bool) {
	if d, ok := parseToken(tok); !ok || d != dev {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(tok)), true
}

// recheckToken reloads one developer's tokens when an unknown one arrives from a bound address, so a
// freshly rotated token works before the next periodic refresh. A small per-developer token bucket bounds
// the Secrets Manager reads that bad tokens from a bound address can cause.
func (g *Gate) recheckToken(ctx context.Context, dev string, sum [32]byte) *devEntry {
	g.recheckMu.Lock()
	lim, ok := g.rechecked[dev]
	if !ok {
		lim = rate.NewLimiter(rate.Every(tokenRecheckEvery), tokenRecheckBurst)
		g.rechecked[dev] = lim
	}
	allowed := lim.Allow()
	g.recheckMu.Unlock()
	if !allowed {
		return nil
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := g.loadTokenState(ctx, dev)
	if err != nil {
		slog.Warn("token recheck failed", "dev", dev, "err", err)
		return nil
	}
	g.snapMu.Lock()
	defer g.snapMu.Unlock()
	cur := g.snap.Load()
	e := cur.devs[dev]
	if e == nil {
		return nil
	}
	if e.tok.gen > st.gen {
		if e.accepts(sum, g.now()) {
			return e
		}
		return nil
	}
	ne := *e
	ne.tok = st
	ns := *cur
	ns.devs = maps.Clone(cur.devs)
	ns.devs[dev] = &ne
	g.snap.Store(&ns)
	if !ne.accepts(sum, g.now()) {
		return nil
	}
	return &ne
}

func (g *Gate) publicAllowed(a netip.Addr) bool {
	snap := g.snap.Load()
	if snap == nil {
		return false
	}
	_, ok := snap.public[a.Unmap()]
	return ok
}

func (g *Gate) loadServers(ctx context.Context) (map[string]netip.Addr, time.Time, error) {
	raw, err := g.sm.Get(ctx, g.prefix+"/devmachines", "")
	if err != nil {
		return nil, time.Time{}, err
	}
	var dd devmachinesDoc
	if err := json.Unmarshal([]byte(raw), &dd); err != nil {
		return nil, time.Time{}, err
	}
	out := make(map[string]netip.Addr, len(dd.Servers))
	for name, s := range dd.Servers {
		a, err := netip.ParseAddr(s.IPv4)
		if err != nil || !a.Is4() {
			slog.Warn("bad devmachine address", "server", name, "ipv4", s.IPv4)
			continue
		}
		out[name] = a
	}
	return out, dd.SyncedAt, nil
}

func (g *Gate) loadNetbird(ctx context.Context) (map[string][]netip.Addr, time.Time, error) {
	raw, err := g.sm.Get(ctx, g.prefix+"/netbird-peers", "")
	if err != nil {
		return nil, time.Time{}, err
	}
	var nd netbirdDoc
	if err := json.Unmarshal([]byte(raw), &nd); err != nil {
		return nil, time.Time{}, err
	}
	out := make(map[string][]netip.Addr, len(nd.Groups))
	for name, ips := range nd.Groups {
		for _, ip := range ips {
			a, err := netip.ParseAddr(ip)
			if err != nil || !a.Is4() {
				slog.Warn("bad netbird peer address", "group", name, "ip", ip)
				continue
			}
			out[name] = append(out[name], a)
		}
	}
	return out, nd.SyncedAt, nil
}

func (g *Gate) loadBlocks(ctx context.Context) (map[string]block, error) {
	raw, err := g.sm.Get(ctx, g.prefix+"/blocks", "")
	if err != nil {
		return nil, err
	}
	var bd blocksDoc
	if err := json.Unmarshal([]byte(raw), &bd); err != nil {
		return nil, err
	}
	return bd.Blocked, nil
}

func (g *Gate) loadKey(ctx context.Context, prov, dev string) (string, error) {
	raw, err := g.sm.Get(ctx, g.prefix+"/keys/"+prov+"/"+dev, "")
	if err != nil {
		return "", err
	}
	var kd keyDoc
	if err := json.Unmarshal([]byte(raw), &kd); err != nil {
		return "", err
	}
	if kd.Key == "" {
		return "", errors.New("key not issued yet")
	}
	return kd.Key, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (g *Gate) refreshLoop(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-g.kick:
			if time.Since(last) < 10*time.Second {
				continue
			}
		}
		last = time.Now()
		if err := g.refresh(ctx); err != nil {
			slog.Error("refresh failed, keeping previous config", "err", err)
		}
	}
}
