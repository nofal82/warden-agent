//go:build linux

package ipc_test

// Attack and failure tests for agent-api R28a (issue #110): no abandoned
// request. Once the request frame is written the executor may already
// have signed a reply and consumed a result_sequence, so the client keeps
// reading after the caller's timeout (ErrLate), up to LATE_REPLY_LIMIT,
// and hands the late reply to the OnSent hook exactly once (AC22a). Stop
// refuses new requests without dialling and Wait outlasts every
// outstanding read (R28a item 2). Written before the implementation; they
// fail to compile until ipc.ErrLate, ErrStopping, IPCWriteTimeout,
// LateReplyLimit, Client.Stop, Client.Wait and Client.SetLateExtra exist.
// Timeouts are shortened through SetTimeouts and SetLateExtra: no test
// waits anything near the real 370 s.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/nofal82/warden-agent/internal/ipc"
)

// outcome is one call of the OnSent done hook.
type outcome struct {
	t   ipc.Type
	r   ipc.Reply
	err error
	at  time.Time
}

// hookRec records every OnSent and done call.
type hookRec struct {
	mu   sync.Mutex
	sent []ipc.Type
	done []outcome
	ch   chan outcome
}

func newHookRec() *hookRec { return &hookRec{ch: make(chan outcome, 16)} }

func (h *hookRec) onSent(t ipc.Type) func(ipc.Reply, error) {
	h.mu.Lock()
	h.sent = append(h.sent, t)
	h.mu.Unlock()
	return func(r ipc.Reply, err error) {
		o := outcome{t: t, r: r, err: err, at: time.Now()}
		h.mu.Lock()
		h.done = append(h.done, o)
		h.mu.Unlock()
		h.ch <- o
	}
}

func (h *hookRec) counts() (sent, done int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.sent), len(h.done)
}

// waitDone waits up to d for the next done call.
func (h *hookRec) waitDone(t *testing.T, d time.Duration) outcome {
	t.Helper()
	select {
	case o := <-h.ch:
		return o
	case <-time.After(d):
		t.Fatalf("done hook not called within %v (R28a: the late outcome must reach the relay)", d)
	}
	return outcome{}
}

// requireDoneOnce checks, after a settle time, that done ran exactly once.
func (h *hookRec) requireDoneOnce(t *testing.T) {
	t.Helper()
	time.Sleep(100 * time.Millisecond)
	if _, n := h.counts(); n != 1 {
		t.Fatalf("done hook called %d times, want exactly once", n)
	}
}

// lateClient is a Client on dir with every reply timeout set to timeout
// and LATE_REPLY_LIMIT shortened to timeout + extra.
func lateClient(t *testing.T, dir string, timeout, extra time.Duration, h *hookRec) *ipc.Client {
	t.Helper()
	cfg := ipc.Config{Dir: dir}
	if h != nil {
		cfg.OnSent = h.onSent
	}
	c := ipc.NewForTest(t, cfg, selfUID, selfUID)
	c.SetTimeouts(time.Second, timeout, timeout, timeout)
	c.SetLateExtra(extra)
	return c
}

// lateCall runs one request of typ with ctx.
func lateCall(ctx context.Context, c *ipc.Client, typ ipc.Type) (ipc.Reply, error) {
	switch typ {
	case ipc.TypeStatus:
		return c.Status(ctx, nil)
	case ipc.TypeExecute:
		return c.Execute(ctx, requestFor(ipc.TypeExecute))
	case ipc.TypeInstallManifest:
		return c.InstallManifest(ctx, requestFor(ipc.TypeInstallManifest))
	}
	return ipc.Reply{}, errors.New("unknown type")
}

// R28a item 1: LATE_REPLY_LIMIT is the type's client timeout +
// IPC_WRITE_TIMEOUT (10 s, executor-ipc §7) + 30 s.
func TestLateReplyLimit(t *testing.T) {
	t.Parallel()
	if ipc.IPCWriteTimeout != 10*time.Second {
		t.Fatalf("IPCWriteTimeout = %v, want 10s (executor-ipc §7)", ipc.IPCWriteTimeout)
	}
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		want    time.Duration
	}{
		{"EXECUTE", ipc.ExecuteReplyTimeout, 370 * time.Second},
		{"trust", ipc.TrustReplyTimeout, 70 * time.Second},
		{"STATUS", ipc.StatusReplyTimeout, 45 * time.Second},
	} {
		if got := ipc.LateReplyLimit(tc.timeout); got != tc.want {
			t.Errorf("LateReplyLimit(%s %v) = %v, want %v", tc.name, tc.timeout, got, tc.want)
		}
	}
}

// AC22a: a reply after the client timeout of each type reaches done with
// the reply itself, once; the caller has already seen ErrLate, which is
// still "executor unavailable" for health (executor-ipc R46).
func TestLateReplyReachesDone(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		typ   ipc.Type
		frame func(testing.TB) []byte
		rtype byte
	}{
		{"STATUS", ipc.TypeStatus, validStatusFrame, 0x81},
		{"INSTALL_MANIFEST", ipc.TypeInstallManifest, validTrustFrame, 0x85},
		{"EXECUTE", ipc.TypeExecute, validExecuteFrame, 0x82},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, delayed(tc.frame(t), 500*time.Millisecond))
			h := newHookRec()
			c := lateClient(t, f.dir, 100*time.Millisecond, 3*time.Second, h)
			_, err := lateCall(context.Background(), c, tc.typ)
			if !errors.Is(err, ipc.ErrLate) || !errors.Is(err, ipc.ErrUnavailable) {
				t.Fatalf("err = %v, want ErrLate wrapping ErrUnavailable", err)
			}
			if _, n := h.counts(); n != 0 {
				t.Fatal("done called before the late reply arrived: the read was abandoned")
			}
			o := h.waitDone(t, 3*time.Second)
			if o.err != nil || o.r.Type != tc.rtype || o.r.Signed == nil {
				t.Fatalf("done got (%+v, %v), want the late signed reply of type %#x", o.r, o.err, tc.rtype)
			}
			h.requireDoneOnce(t)
		})
	}
}

// R28a item 1: no late reply. The executor closing the connection, the
// executor staying silent past LATE_REPLY_LIMIT, and a late frame that
// fails the R15 checks each end the read with one done error, never a
// reply, and the silent case ends at about the limit, not before.
func TestLateNoReply(t *testing.T) {
	t.Parallel()
	const timeout, extra = 100 * time.Millisecond, 400 * time.Millisecond
	for _, tc := range []struct {
		name     string
		step     func(t *testing.T) step
		earliest time.Duration // from the call
	}{
		{"executor closes", func(*testing.T) step {
			return step{mode: modeClose, delay: 250 * time.Millisecond}
		}, 200 * time.Millisecond},
		{"silent past the limit", func(*testing.T) step { return stallAfter(nil) }, timeout + extra - 50*time.Millisecond},
		{"late frame of the wrong reply type", func(t *testing.T) step {
			return delayed(validExecuteFrame(t), 250*time.Millisecond)
		}, 200 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, tc.step(t))
			h := newHookRec()
			c := lateClient(t, f.dir, timeout, extra, h)
			start := time.Now()
			if _, err := c.Status(context.Background(), nil); !errors.Is(err, ipc.ErrLate) {
				t.Fatalf("caller err = %v, want ErrLate", err)
			}
			o := h.waitDone(t, 3*time.Second)
			if o.err == nil || o.r.Type != 0 {
				t.Fatalf("done got (%+v, %v), want an error and no reply", o.r, o.err)
			}
			if el := o.at.Sub(start); el < tc.earliest || el > timeout+extra+time.Second {
				t.Fatalf("read ended after %v, want between %v and about the limit %v", el, tc.earliest, timeout+extra)
			}
			h.requireDoneOnce(t)
		})
	}
}

// R28a: a ctx cancelled after the frame is written ends the caller's wait
// with ctx.Err() but not the read: the reply still reaches done.
func TestLateCtxCancelAfterWrite(t *testing.T) {
	t.Parallel()
	f := newFake(t, delayed(validExecuteFrame(t), 400*time.Millisecond))
	h := newHookRec()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := ipc.NewForTest(t, ipc.Config{Dir: f.dir, OnSent: func(typ ipc.Type) func(ipc.Reply, error) {
		d := h.onSent(typ)
		cancel() // the frame is written: cancel now
		return d
	}}, selfUID, selfUID)
	c.SetTimeouts(time.Second, 2*time.Second, 2*time.Second, 2*time.Second)
	c.SetLateExtra(2 * time.Second)
	_, err := c.Execute(ctx, requestFor(ipc.TypeExecute))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if _, n := h.counts(); n != 0 {
		t.Fatal("done called before the reply: the cancel aborted the read")
	}
	o := h.waitDone(t, 3*time.Second)
	if o.err != nil || o.r.Type != 0x82 {
		t.Fatalf("done got (%+v, %v), want the EXECUTE reply", o.r, o.err)
	}
	h.requireDoneOnce(t)
}

// A ctx cancelled before the write aborts as today: no frame, no done
// call and no outstanding read (Wait returns at once).
func TestLateCtxCancelBeforeWrite(t *testing.T) {
	t.Parallel()
	f := newFake(t, write(validStatusFrame(t)))
	h := newHookRec()
	c := lateClient(t, f.dir, time.Second, time.Second, h)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Status(ctx, nil); err == nil {
		t.Fatal("request with a cancelled ctx succeeded")
	}
	waited := make(chan struct{})
	go func() { c.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Wait blocked with no request outstanding")
	}
	if s, d := h.counts(); s != 0 || d != 0 {
		t.Fatalf("OnSent %d, done %d; want neither for a request never written", s, d)
	}
	requireNoBytes(t, f)
}

// R28a item 2: after Stop no new agent-socket request is sent: every
// method returns ErrStopping and nothing is dialled.
func TestStopRefusesNewRequests(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		do   func(*ipc.Client) error
	}{
		{"Status", func(c *ipc.Client) error { _, err := c.Status(context.Background(), challenge32()); return err }},
		{"Execute", func(c *ipc.Client) error { _, err := c.Execute(context.Background(), fakeEnvelope(64)); return err }},
		{"ExecuteUntil", func(c *ipc.Client) error {
			_, err := c.ExecuteUntil(context.Background(), fakeEnvelope(64), time.Now().Add(2*time.Second))
			return err
		}},
		{"InstallManifest", func(c *ipc.Client) error {
			_, err := c.InstallManifest(context.Background(), fakeEnvelope(96))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(validStatusFrame(t)))
			h := newHookRec()
			c := lateClient(t, f.dir, time.Second, time.Second, h)
			var dials int
			var mu sync.Mutex
			c.SetOnDial(func(string) { mu.Lock(); dials++; mu.Unlock() })
			c.Stop()
			if err := tc.do(c); !errors.Is(err, ipc.ErrStopping) {
				t.Fatalf("err = %v, want ErrStopping", err)
			}
			mu.Lock()
			n := dials
			mu.Unlock()
			if n != 0 || f.conns() != 0 {
				t.Fatalf("%d dials, %d connections after Stop; want none", n, f.conns())
			}
			if s, _ := h.counts(); s != 0 {
				t.Fatal("OnSent called after Stop")
			}
		})
	}
}

// R28a item 2: Wait outlasts an outstanding read: it blocks until the
// late reply has reached done, then returns.
func TestWaitBlocksWhileOutstanding(t *testing.T) {
	t.Parallel()
	f := newFake(t, delayed(validExecuteFrame(t), 600*time.Millisecond))
	h := newHookRec()
	c := lateClient(t, f.dir, 100*time.Millisecond, 3*time.Second, h)
	if _, err := c.Execute(context.Background(), requestFor(ipc.TypeExecute)); !errors.Is(err, ipc.ErrLate) {
		t.Fatalf("err = %v, want ErrLate", err)
	}
	c.Stop()
	waited := make(chan time.Time, 1)
	go func() { c.Wait(); waited <- time.Now() }()
	select {
	case <-waited:
		t.Fatal("Wait returned while the EXECUTE read was outstanding")
	case <-time.After(200 * time.Millisecond):
	}
	var at time.Time
	select {
	case at = <-waited:
	case <-time.After(3 * time.Second):
		t.Fatal("Wait did not return after the late reply")
	}
	o := h.waitDone(t, time.Second)
	if o.err != nil || o.r.Type != 0x82 || o.at.After(at) {
		t.Fatalf("done (%+v, %v) at %v, Wait returned at %v; want the reply delivered before Wait returns", o.r, o.err, o.at, at)
	}
}

// LateReplyLimit is the client timeout + 40 s for every timeout the
// client can hold (0 to a day): never shorter than the timeout itself.
func FuzzLateReplyLimit(f *testing.F) {
	for _, d := range []time.Duration{0, 1, ipc.StatusReplyTimeout, ipc.TrustReplyTimeout, ipc.ExecuteReplyTimeout, 24 * time.Hour} {
		f.Add(int64(d))
	}
	f.Fuzz(func(t *testing.T, n int64) {
		if n < 0 || n > int64(24*time.Hour) {
			t.Skip()
		}
		d := time.Duration(n)
		if got, want := ipc.LateReplyLimit(d), d+ipc.IPCWriteTimeout+30*time.Second; got != want {
			t.Fatalf("LateReplyLimit(%v) = %v, want %v", d, got, want)
		}
	})
}

// R28a (spec and security review MEDIUM): a ctx cancelled after the whole
// frame was written, before the cancel hook is stopped, must not abandon
// the request: the reply is still read and reaches done once.
func TestLateCancelBetweenWriteAndStop(t *testing.T) {
	t.Parallel()
	f := newFake(t, delayed(validStatusFrame(t), 200*time.Millisecond))
	h := newHookRec()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := lateClient(t, f.dir, 2*time.Second, 2*time.Second, h)
	c.SetAfterWrite(func() {
		cancel()
		time.Sleep(50 * time.Millisecond) // let the cancel hook run first
	})
	if _, err := c.Status(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	o := h.waitDone(t, 3*time.Second)
	if o.err != nil || o.r.Type != 0x81 {
		t.Fatalf("done got (%+v, %v), want the STATUS reply", o.r, o.err)
	}
	h.requireDoneOnce(t)
}

// R28a item 2 under -race: Stop and Wait racing new requests. Every
// request either is refused with ErrStopping or has its read finished
// when Wait returns.
func TestStopWaitRace(t *testing.T) {
	t.Parallel()
	steps := make([]step, 0, 16)
	for range 16 {
		steps = append(steps, write(validStatusFrame(t)))
	}
	f := newFake(t, steps...)
	h := newHookRec()
	c := lateClient(t, f.dir, time.Second, time.Second, h)
	var wg sync.WaitGroup
	var refused, answered sync.Map
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Status(context.Background(), nil)
			if errors.Is(err, ipc.ErrStopping) {
				refused.Store(i, true)
			} else {
				answered.Store(i, true)
			}
		}()
	}
	c.Stop()
	c.Wait()
	sentAtWait, doneAtWait := h.counts()
	if sentAtWait != doneAtWait {
		t.Fatalf("Wait returned with %d sent and %d done: a read is still outstanding", sentAtWait, doneAtWait)
	}
	wg.Wait()
	if _, err := c.Status(context.Background(), nil); !errors.Is(err, ipc.ErrStopping) {
		t.Fatalf("after Stop: err = %v, want ErrStopping", err)
	}
}
