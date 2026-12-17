//go:build linux

package ipc

import (
	"context"
	"testing"
	"time"
)

// NewForTest returns a Client from New with the R5 owner and peer uids
// replaced, so an unprivileged test can stand in for root. It stops the
// test cleanly when New fails (the stub returns an error today).
func NewForTest(t testing.TB, cfg Config, ownerUID, peerUID uint32) *Client {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatalf("New(%+v): %v", cfg, err)
	}
	if c == nil {
		t.Fatal("New returned a nil Client and no error")
	}
	c.ownerUID = ownerUID
	c.peerUID = peerUID
	return c
}

// SetOnDial records the exact path passed to connect (R5 (c)).
func (c *Client) SetOnDial(f func(path string)) { c.onDial = f }

// SetClock replaces the R47 clock and backoff sleep.
func (c *Client) SetClock(now func() time.Time, sleep func(ctx context.Context, d time.Duration) error) {
	c.now = now
	c.sleep = sleep
}

// SetTimeouts replaces the §7 client timeouts.
func (c *Client) SetTimeouts(connect, status, trust, execute time.Duration) {
	c.timeouts.connect = connect
	c.timeouts.status = status
	c.timeouts.trust = trust
	c.timeouts.execute = execute
}

// SetInterval shortens StatusInterval for Monitor.Run tests.
func (m *Monitor) SetInterval(d time.Duration) { m.interval = d }

// SetLateExtra replaces the IPC_WRITE_TIMEOUT + 30 s that LATE_REPLY_LIMIT
// adds to a client timeout (agent-api R28a).
func (c *Client) SetLateExtra(d time.Duration) { c.timeouts.lateExtra = d }

// SetAfterWrite runs f between the request write and the cancel hook's
// stop, to place a cancellation exactly there (R28a review).
func (c *Client) SetAfterWrite(f func()) { c.afterWrite = f }
