package ipcserver

import (
	"log/slog"
	"sync"
	"time"
)

// bucket is a token bucket with a fixed rate and burst (§7). It starts full.
type bucket struct {
	tokens, burst, perSec float64
	last                  time.Time
}

func (b *bucket) take(now time.Time) bool {
	if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens = min(b.burst, b.tokens+dt*b.perSec)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// limits holds one bucket per (socket, type) for one socket (R17).
type limits struct {
	mu      sync.Mutex
	buckets map[Type]*bucket
}

func newLimits(now time.Time) *limits {
	rate := func(perSec, burst float64) *bucket {
		return &bucket{tokens: burst, burst: burst, perSec: perSec, last: now}
	}
	return &limits{buckets: map[Type]*bucket{
		TypeStatus:                   rate(2, 10),
		TypeExecute:                  rate(2, 10),
		TypeInstallKeyset:            rate(10.0/60, 5),
		TypeInstallManifest:          rate(10.0/60, 5),
		TypeInstallCA:                rate(10.0/60, 5),
		TypeInstallKeysetWithMinimum: rate(10.0/60, 5),
		TypeInstallCatalog:           rate(4.0/60, 2),
	}}
}

func (l *limits) allow(t Type, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[t]
	return ok && b.take(now)
}

// logBudget is R48: at most 10 lines per second with a burst of 50, then
// one summary line per minute with the number dropped.
type logBudget struct {
	mu      sync.Mutex
	b       bucket
	dropped int
	lastSum time.Time
}

func newLogBudget(now time.Time) *logBudget {
	return &logBudget{b: bucket{tokens: 50, burst: 50, perSec: 10, last: now}, lastSum: now}
}

// event logs one IPC event: reason, peer uid and pid, type and length only,
// never payload bytes.
func (l *logBudget) event(now time.Time, reason string, uid uint32, pid int32, t Type, length uint32) {
	l.mu.Lock()
	ok := l.b.take(now)
	if !ok {
		l.dropped++
	}
	l.mu.Unlock()
	l.flush(now)
	if ok {
		slog.Warn("ipc event", "reason", reason, "uid", uid, "pid", pid, "type", uint8(t), "length", length)
	}
}

// flush writes the summary of dropped lines, at most once per minute.
func (l *logBudget) flush(now time.Time) {
	l.mu.Lock()
	dropped := 0
	if l.dropped > 0 && now.Sub(l.lastSum) >= time.Minute {
		dropped, l.dropped, l.lastSum = l.dropped, 0, now
	}
	l.mu.Unlock()
	if dropped > 0 {
		slog.Warn("ipc log lines dropped", "count", dropped)
	}
}
