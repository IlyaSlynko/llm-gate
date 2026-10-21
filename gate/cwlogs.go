package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
)

const (
	cwEventOverhead = 26 // bytes CloudWatch adds per event when sizing a batch
	cwMaxEventBytes = 256*1024 - cwEventOverhead
	cwShutdownFlush = 5 * time.Second
)

type cwClient interface {
	CreateLogStream(ctx context.Context, in *cloudwatchlogs.CreateLogStreamInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.CreateLogStreamOutput, error)
	PutLogEvents(ctx context.Context, in *cloudwatchlogs.PutLogEventsInput, opts ...func(*cloudwatchlogs.Options)) (*cloudwatchlogs.PutLogEventsOutput, error)
}

type cwEvent struct {
	ts  int64
	msg string
}

// cwShipper is an io.Writer for the slog JSON handler that forwards each log line to CloudWatch Logs.
// Write never blocks: when the buffer is full the line is dropped and counted.
type cwShipper struct {
	c             cwClient
	group, stream string
	ch            chan cwEvent
	dropped       atomic.Int64
	done          chan struct{}

	now        func() time.Time
	flushEvery time.Duration
	maxEvents  int
	maxBytes   int
	putTries   int
	backoff    func(attempt int) time.Duration
}

func newCWShipper(c cwClient, group, stream string, capacity int) *cwShipper {
	return &cwShipper{
		c: c, group: group, stream: stream,
		ch:         make(chan cwEvent, capacity),
		done:       make(chan struct{}),
		now:        time.Now,
		flushEvery: 5 * time.Second,
		maxEvents:  500,
		maxBytes:   900 * 1024,
		putTries:   4,
		backoff: func(attempt int) time.Duration {
			return min(time.Duration(1<<min(attempt, 6))*time.Second, time.Minute)
		},
	}
}

func cwStreamName(start time.Time) string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "llm-gate"
	}
	return host + "-" + start.UTC().Format("20060102T150405")
}

func (s *cwShipper) Write(p []byte) (int, error) {
	msg := strings.TrimRight(string(p), "\n")
	if msg == "" {
		return len(p), nil
	}
	if len(msg) > cwMaxEventBytes {
		msg = msg[:cwMaxEventBytes]
	}
	select {
	case s.ch <- cwEvent{ts: s.now().UnixMilli(), msg: msg}:
	default:
		s.dropped.Add(1)
	}
	return len(p), nil
}

// Run ships until ctx is cancelled, then drains the buffer and flushes once more with a short timeout.
func (s *cwShipper) Run(ctx context.Context) {
	defer close(s.done)
	if !s.createStream(ctx) {
		return
	}
	t := time.NewTicker(s.flushEvery)
	defer t.Stop()
	var batch []cwEvent
	size := 0
	flush := func(fctx context.Context) {
		if n := s.dropped.Swap(0); n > 0 {
			batch = append(batch, cwEvent{ts: s.now().UnixMilli(), msg: fmt.Sprintf(`{"msg":"cwlogs dropped","n":%d}`, n)})
		}
		if len(batch) > 0 {
			s.put(fctx, batch)
		}
		batch, size = batch[:0], 0
	}
	add := func(fctx context.Context, ev cwEvent) {
		cost := len(ev.msg) + cwEventOverhead
		if len(batch) > 0 && (len(batch) >= s.maxEvents || size+cost > s.maxBytes) {
			flush(fctx)
		}
		batch = append(batch, ev)
		size += cost
		if len(batch) >= s.maxEvents {
			flush(fctx)
		}
	}
	for {
		select {
		case ev := <-s.ch:
			add(ctx, ev)
		case <-t.C:
			flush(ctx)
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), cwShutdownFlush)
			defer cancel()
			for {
				select {
				case ev := <-s.ch:
					add(fctx, ev)
					continue
				default:
				}
				break
			}
			flush(fctx)
			return
		}
	}
}

// Done is closed once Run has returned, i.e. after the final flush.
func (s *cwShipper) Done() <-chan struct{} { return s.done }

func (s *cwShipper) createStream(ctx context.Context) bool {
	for attempt := 0; ; attempt++ {
		_, err := s.c.CreateLogStream(ctx, &cloudwatchlogs.CreateLogStreamInput{
			LogGroupName: aws.String(s.group), LogStreamName: aws.String(s.stream)})
		var exists *types.ResourceAlreadyExistsException
		if err == nil || errors.As(err, &exists) {
			return true
		}
		slog.Warn("cwlogs: cannot create log stream, retrying", "group", s.group, "stream", s.stream, "err", err)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(s.backoff(attempt)):
		}
	}
}

func (s *cwShipper) put(ctx context.Context, batch []cwEvent) {
	// Writers race between taking the timestamp and enqueueing; CloudWatch wants each batch in order.
	slices.SortStableFunc(batch, func(a, b cwEvent) int { return cmp.Compare(a.ts, b.ts) })
	events := make([]types.InputLogEvent, len(batch))
	for i, ev := range batch {
		events[i] = types.InputLogEvent{Message: aws.String(ev.msg), Timestamp: aws.Int64(ev.ts)}
	}
	in := &cloudwatchlogs.PutLogEventsInput{LogGroupName: aws.String(s.group), LogStreamName: aws.String(s.stream), LogEvents: events}
	for attempt := 0; attempt < s.putTries; attempt++ {
		_, err := s.c.PutLogEvents(ctx, in)
		if err == nil {
			return
		}
		var missing *types.ResourceNotFoundException
		if errors.As(err, &missing) {
			_, _ = s.c.CreateLogStream(ctx, &cloudwatchlogs.CreateLogStreamInput{
				LogGroupName: aws.String(s.group), LogStreamName: aws.String(s.stream)})
		}
		slog.Warn("cwlogs: put failed", "attempt", attempt+1, "events", len(events), "err", err)
		if attempt+1 == s.putTries {
			break
		}
		select {
		case <-ctx.Done():
			s.dropped.Add(int64(len(events)))
			return
		case <-time.After(s.backoff(attempt)):
		}
	}
	s.dropped.Add(int64(len(events)))
}
