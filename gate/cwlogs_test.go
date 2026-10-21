package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
)

type fakeCW struct {
	mu          sync.Mutex
	createFails int
	putFails    int
	creates     int
	batches     [][]types.InputLogEvent
	putCalls    int
}

func (f *fakeCW) CreateLogStream(_ context.Context, in *cloudwatchlogs.CreateLogStreamInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.CreateLogStreamOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.creates++
	if f.createFails > 0 {
		f.createFails--
		return nil, errors.New("throttled")
	}
	if f.creates > 1 {
		return nil, &types.ResourceAlreadyExistsException{}
	}
	return &cloudwatchlogs.CreateLogStreamOutput{}, nil
}

func (f *fakeCW) PutLogEvents(_ context.Context, in *cloudwatchlogs.PutLogEventsInput, _ ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.PutLogEventsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putCalls++
	if f.putFails > 0 {
		f.putFails--
		return nil, errors.New("service unavailable")
	}
	f.batches = append(f.batches, append([]types.InputLogEvent(nil), in.LogEvents...))
	return &cloudwatchlogs.PutLogEventsOutput{}, nil
}

func (f *fakeCW) snapshot() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out [][]string
	for _, b := range f.batches {
		var msgs []string
		for _, e := range b {
			msgs = append(msgs, *e.Message)
		}
		out = append(out, msgs)
	}
	return out
}

func testShipper(c cwClient, capacity int) *cwShipper {
	s := newCWShipper(c, "/llm-gate/requests", "host-20261019T120000", capacity)
	s.flushEvery = time.Hour
	s.backoff = func(int) time.Duration { return time.Millisecond }
	return s
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestShipperBatchesByCountAndFlushesOnShutdown(t *testing.T) {
	cw := &fakeCW{}
	s := testShipper(cw, 100)
	s.maxEvents = 3
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx)
	for i := range 7 {
		if n, err := s.Write([]byte(`{"msg":"req","i":` + string(rune('0'+i)) + "}\n")); err != nil || n == 0 {
			t.Fatalf("write: %d %v", n, err)
		}
	}
	waitFor(t, func() bool { return len(cw.snapshot()) == 2 })
	cancel()
	<-s.Done()
	got := cw.snapshot()
	if len(got) != 3 || len(got[0]) != 3 || len(got[1]) != 3 || len(got[2]) != 1 {
		t.Fatalf("batches %v", got)
	}
	if got[2][0] != `{"msg":"req","i":6}` {
		t.Errorf("newline not trimmed or wrong order: %q", got[2][0])
	}
}

func TestShipperSortsBatchChronologically(t *testing.T) {
	cw := &fakeCW{}
	s := testShipper(cw, 100)
	base := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	offsets := []time.Duration{3 * time.Second, time.Second, 2 * time.Second}
	s.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		if len(offsets) == 0 {
			return base.Add(time.Hour)
		}
		d := offsets[0]
		offsets = offsets[1:]
		return base.Add(d)
	}
	for _, m := range []string{"c", "a", "b"} {
		_, _ = s.Write([]byte(m + "\n"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx)
	cancel()
	<-s.Done()
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if len(cw.batches) != 1 {
		t.Fatalf("batches %d", len(cw.batches))
	}
	var prev int64
	var order []string
	for _, e := range cw.batches[0] {
		if *e.Timestamp < prev {
			t.Errorf("events out of order")
		}
		prev = *e.Timestamp
		order = append(order, *e.Message)
	}
	if strings.Join(order, "") != "abc" {
		t.Errorf("order %v", order)
	}
}

func TestShipperDropsWhenFullWithoutBlocking(t *testing.T) {
	cw := &fakeCW{}
	s := testShipper(cw, 2)
	start := time.Now()
	for range 5 {
		_, _ = s.Write([]byte("line\n"))
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Error("Write blocked on a full buffer")
	}
	if n := s.dropped.Load(); n != 3 {
		t.Fatalf("dropped %d, want 3", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx)
	cancel()
	<-s.Done()
	got := cw.snapshot()
	if len(got) != 1 || len(got[0]) != 3 {
		t.Fatalf("batches %v", got)
	}
	var drop struct {
		Msg string `json:"msg"`
		N   int    `json:"n"`
	}
	found := false
	for _, m := range got[0] {
		if json.Unmarshal([]byte(m), &drop) == nil && drop.Msg == "cwlogs dropped" {
			found = drop.N == 3
		}
	}
	if !found {
		t.Errorf("drop count not reported: %v", got[0])
	}
}

func TestShipperRetriesStreamCreation(t *testing.T) {
	cw := &fakeCW{createFails: 2}
	s := testShipper(cw, 100)
	_, _ = s.Write([]byte("buffered while the stream is missing\n"))
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx)
	waitFor(t, func() bool { cw.mu.Lock(); defer cw.mu.Unlock(); return cw.creates >= 3 })
	cancel()
	<-s.Done()
	if got := cw.snapshot(); len(got) != 1 || got[0][0] != "buffered while the stream is missing" {
		t.Errorf("batches %v", got)
	}
}

func TestShipperDropsBatchAfterPutRetries(t *testing.T) {
	cw := &fakeCW{putFails: 4}
	s := testShipper(cw, 100)
	s.maxEvents = 2
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx)
	_, _ = s.Write([]byte("a\n"))
	_, _ = s.Write([]byte("b\n"))
	waitFor(t, func() bool { cw.mu.Lock(); defer cw.mu.Unlock(); return cw.putCalls >= 4 })
	waitFor(t, func() bool { return s.dropped.Load() == 2 })
	_, _ = s.Write([]byte("c\n"))
	cancel()
	<-s.Done()
	got := cw.snapshot()
	if len(got) != 1 || len(got[0]) != 2 || !strings.Contains(strings.Join(got[0], " "), `"n":2`) {
		t.Errorf("after a failed batch the next one must carry the drop count: %v", got)
	}
}

func TestLogHealthLine(t *testing.T) {
	e := newEnv(t, nil, okUpstream)
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	defer slog.SetDefault(prev)
	e.gate.logHealth()
	var v map[string]any
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("health line: %v %q", err, buf.String())
	}
	for _, k := range []string{"devs", "config_age_s", "token_fallbacks", "devs_without_token", "dev_machines", "devmachines_age_s", "inflight"} {
		if _, ok := v[k]; !ok {
			t.Errorf("health line lacks %s: %v", k, v)
		}
	}
	if v["msg"] != "health" || v["devs"] != 1.0 {
		t.Errorf("health line %v", v)
	}
}
