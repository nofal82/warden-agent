//go:build linux

package ipc_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// fakeClock is the R47 clock: each requested sleep is recorded and moves
// the clock forward by exactly that amount.
type fakeClock struct {
	mu      sync.Mutex
	t       time.Time
	sleeps  []time.Duration
	onSleep func()
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	c.t = c.t.Add(d)
	hook := c.onSleep
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	return ctx.Err()
}

func (c *fakeClock) recorded() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.sleeps...)
}

// The clock starts at the real time so that any deadline derived from it
// is still in the future.
func retryClient(t *testing.T, f *fakeExecutor) (*ipc.Client, *fakeClock) {
	t.Helper()
	c := client(t, f.dir)
	clk := &fakeClock{t: time.Now()}
	c.SetClock(clk.now, clk.sleep)
	return c, clk
}

func requireSameRequests(t *testing.T, recs []record, want []byte, n int) {
	t.Helper()
	if len(recs) != n {
		t.Fatalf("%d sends, want %d", len(recs), n)
	}
	for i, r := range recs {
		if !bytes.Equal(r.payload, want) || r.header[1] != byte(ipc.TypeExecute) {
			t.Fatalf("send %d differs from the original EXECUTE bytes", i)
		}
	}
}

// R47, AC23: re-send the identical bytes after each retryable answer,
// with backoff 1 s, 2 s, 4 s, ...; a signed reply ends it at once.
func TestExecuteUntilRetriesThenDelivers(t *testing.T) {
	t.Parallel()
	f := newFake(t,
		write(refusalFrame(t, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY)),
		write(refusalFrame(t, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED)),
		write(refusalFrame(t, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN)),
		closeNoReply(),
		write(validExecuteFrame(t)),
	)
	c, clk := retryClient(t, f)
	env := fakeEnvelope(300)
	r, err := c.ExecuteUntil(contextFor(), env, clk.now().Add(time.Hour))
	if err != nil {
		t.Fatalf("ExecuteUntil: %v", err)
	}
	if r.Type != 0x82 || len(r.Signed) == 0 {
		t.Fatalf("reply = %+v, want the signed result", r)
	}
	requireSameRequests(t, f.Records(), env, 5)
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}
	if got := clk.recorded(); !equalDurations(got, want) {
		t.Fatalf("sleeps = %v, want %v", got, want)
	}
}

// R47: the backoff caps at 30 s and the re-sends stop once the clock
// reaches expires_at + MAX_SKEW, with ErrNotDelivered.
func TestExecuteUntilStopsAtDeadline(t *testing.T) {
	t.Parallel()
	f := newFake(t, write(refusalFrame(t, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY)))
	c, clk := retryClient(t, f)
	env := fakeEnvelope(200)
	start := clk.now()
	// Sends at +0, 1, 3, 7, 15, 31, 61, 91 s are before the stop at +100 s.
	_, err := c.ExecuteUntil(contextFor(), env, start.Add(100*time.Second))
	if !errors.Is(err, ipc.ErrNotDelivered) {
		t.Fatalf("err = %v, want ErrNotDelivered", err)
	}
	requireSameRequests(t, f.Records(), env, 8)
	got := clk.recorded()
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i := range want {
		want[i] *= time.Second
	}
	if len(got) < len(want) || !equalDurations(got[:len(want)], want) || len(got) > len(want)+1 {
		t.Fatalf("sleeps = %v, want %v and at most one final sleep", got, want)
	}
	for _, d := range got {
		if d > ipc.RetryMax {
			t.Fatalf("sleep %v over RetryMax", d)
		}
	}
}

// R47, §4.3: a non-retryable refusal is returned without a re-send.
func TestExecuteUntilNonRetryable(t *testing.T) {
	t.Parallel()
	for _, code := range []wardenv1.IpcRefusalCode{
		wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_RESULT_KEY_UNAVAILABLE,
	} {
		t.Run(code.String(), func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(refusalFrame(t, code)), write(validExecuteFrame(t)))
			c, clk := retryClient(t, f)
			r, err := c.ExecuteUntil(contextFor(), fakeEnvelope(64), clk.now().Add(time.Hour))
			if err != nil {
				t.Fatalf("err = %v, want nil with the refusal", err)
			}
			if r.Type != ipc.ReplyRefusal || r.Refusal != code {
				t.Fatalf("reply = %+v, want refusal %v", r, code)
			}
			if n := len(f.Records()); n != 1 {
				t.Fatalf("%d sends, want 1", n)
			}
			if s := clk.recorded(); len(s) != 0 {
				t.Fatalf("slept %v, want no backoff", s)
			}
		})
	}
}

// Cancelling the context stops the re-sends.
func TestExecuteUntilContextCancel(t *testing.T) {
	t.Parallel()
	f := newFake(t, write(refusalFrame(t, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY)))
	c, clk := retryClient(t, f)
	ctx, cancel := context.WithCancel(contextFor())
	defer cancel()
	clk.onSleep = cancel
	done := make(chan error, 1)
	go func() {
		_, err := c.ExecuteUntil(ctx, fakeEnvelope(64), clk.now().Add(time.Hour))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ExecuteUntil did not stop after cancel")
	}
	if n := len(f.Records()); n != 1 {
		t.Fatalf("%d sends, want 1", n)
	}
}

func equalDurations(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
