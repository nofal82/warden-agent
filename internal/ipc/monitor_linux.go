package ipc

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Monitor keeps the agent's "executor unavailable" health (R46) from its
// STATUS requests (R47). It records only success or failure: the status
// body is never used as authority here (R6).
type Monitor struct {
	c          *Client
	outboxFull func() bool
	ok         atomic.Bool
	mu         sync.Mutex // one STATUS at a time, so results land in order
	onReply    func(Reply)
	interval   time.Duration // StatusInterval; tests shorten it
}

// NewMonitor returns a Monitor. outboxFull reports the outbox's
// OUTBOX_FULL condition (agent-api R33); onReply, if not nil, receives
// every valid STATUS reply.
func NewMonitor(c *Client, outboxFull func() bool, onReply func(Reply)) *Monitor {
	return &Monitor{c: c, outboxFull: outboxFull, onReply: onReply, interval: StatusInterval}
}

// Available reports whether the last STATUS request succeeded.
func (m *Monitor) Available() bool { return m.ok.Load() }

// Start sends the STATUS at agent start (R47; sent even when the outbox
// is full) and returns whether it succeeded.
func (m *Monitor) Start(ctx context.Context) bool { return m.status(ctx, nil) }

// Request sends a STATUS the control plane asked for, with its
// challenge. It sends nothing while the outbox is full (R47).
func (m *Monitor) Request(ctx context.Context, challenge []byte) bool {
	if m.full() {
		return false
	}
	return m.status(ctx, challenge)
}

// Run sends STATUS every interval until ctx is done, skipping a tick
// while the outbox is full (R47).
func (m *Monitor) Run(ctx context.Context) {
	t := time.NewTicker(m.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !m.full() {
				m.status(ctx, nil)
			}
		}
	}
}

func (m *Monitor) full() bool { return m.outboxFull != nil && m.outboxFull() }

// status is one STATUS: a refusal is no valid status reply (R46).
func (m *Monitor) status(ctx context.Context, challenge []byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, err := m.c.Status(ctx, challenge)
	ok := err == nil && r.Type != ReplyRefusal
	m.ok.Store(ok)
	if ok && m.onReply != nil {
		m.onReply(r)
	}
	return ok
}
