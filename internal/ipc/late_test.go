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
	"bytes"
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

// requireDoneOnce checks that done ran exactly once. It first waits for
// every outstanding read of c to end (Client.Wait), so the count is final
// without a settle sleep.
func (h *hookRec) requireDoneOnce(t *testing.T, c *ipc.Client) {
	t.Helper()
	c.Wait()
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
			gate := make(chan struct{})
			f := newFake(t, gated(tc.frame(t), gate))
			h := newHookRec()
			c := lateClient(t, f.dir, 100*time.Millisecond, 3*time.Second, h)
			_, err := lateCall(context.Background(), c, tc.typ)
			if !errors.Is(err, ipc.ErrLate) || !errors.Is(err, ipc.ErrUnavailable) {
				t.Fatalf("err = %v, want ErrLate wrapping ErrUnavailable", err)
			}
			if _, n := h.counts(); n != 0 {
				t.Fatal("done called before the late reply arrived: the read was abandoned")
			}
			close(gate) // the reply leaves only after the caller saw ErrLate
			o := h.waitDone(t, 3*time.Second)
			if o.err != nil || o.r.Type != tc.rtype || o.r.Signed == nil {
				t.Fatalf("done got (%+v, %v), want the late signed reply of type %#x", o.r, o.err, tc.rtype)
			}
			h.requireDoneOnce(t, c)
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
		name string
		step func(t *testing.T, gate chan struct{}) step
		// silent: no gate; the read must last until the limit.
		silent bool
	}{
		{"executor closes", func(_ *testing.T, gate chan struct{}) step {
			return step{mode: modeClose, gate: gate}
		}, false},
		{"silent past the limit", func(*testing.T, chan struct{}) step { return stallAfter(nil) }, true},
		{"late frame of the wrong reply type", func(t *testing.T, gate chan struct{}) step {
			return gated(validExecuteFrame(t), gate)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gate := make(chan struct{})
			f := newFake(t, tc.step(t, gate))
			h := newHookRec()
			c := lateClient(t, f.dir, timeout, extra, h)
			start := time.Now()
			if _, err := c.Status(context.Background(), nil); !errors.Is(err, ipc.ErrLate) {
				t.Fatalf("caller err = %v, want ErrLate", err)
			}
			lateAt := time.Now()
			if _, n := h.counts(); n != 0 {
				t.Fatal("done called before the executor acted: the read was abandoned")
			}
			close(gate) // the close or the bad frame comes after ErrLate
			o := h.waitDone(t, 3*time.Second)
			if o.err == nil || o.r.Type != 0 {
				t.Fatalf("done got (%+v, %v), want an error and no reply", o.r, o.err)
			}
			// A read deadline never fires early, so the silent case ends at
			// the limit or after it; the upper bound is generous slack.
			earliest := lateAt.Sub(start)
			if tc.silent {
				earliest = timeout + extra
			}
			if el := o.at.Sub(start); el < earliest || el > timeout+extra+2*time.Second {
				t.Fatalf("read ended after %v, want between %v and about the limit %v", el, earliest, timeout+extra)
			}
			h.requireDoneOnce(t, c)
		})
	}
}

// R28a: a ctx cancelled after the frame is written ends the caller's wait
// with ctx.Err() but not the read: the reply still reaches done.
func TestLateCtxCancelAfterWrite(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	f := newFake(t, gated(validExecuteFrame(t), gate))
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
	close(gate) // the reply leaves only after the caller saw the cancel
	o := h.waitDone(t, 3*time.Second)
	if o.err != nil || o.r.Type != 0x82 {
		t.Fatalf("done got (%+v, %v), want the EXECUTE reply", o.r, o.err)
	}
	h.requireDoneOnce(t, c)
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
		{"InstallManifestAwait", func(c *ipc.Client) error {
			_, err := c.InstallManifestAwait(context.Background(), fakeEnvelope(96))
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
	gate := make(chan struct{})
	f := newFake(t, gated(validExecuteFrame(t), gate))
	h := newHookRec()
	c := lateClient(t, f.dir, 100*time.Millisecond, 3*time.Second, h)
	if _, err := c.Execute(context.Background(), requestFor(ipc.TypeExecute)); !errors.Is(err, ipc.ErrLate) {
		t.Fatalf("err = %v, want ErrLate", err)
	}
	c.Stop()
	waited := make(chan time.Time, 1)
	go func() { c.Wait(); waited <- time.Now() }()
	// The reply is held by the gate, so Wait has no right to return during
	// this window however slow the runner is (the limit is 3 s away).
	select {
	case <-waited:
		t.Fatal("Wait returned while the EXECUTE read was outstanding")
	case <-time.After(200 * time.Millisecond):
	}
	close(gate)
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
	gate := make(chan struct{})
	f := newFake(t, gated(validStatusFrame(t), gate))
	h := newHookRec()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := lateClient(t, f.dir, 2*time.Second, 2*time.Second, h)
	c.SetAfterWrite(func() {
		cancel()
		// Kept on purpose (issue #133 review): the cancel hook is a
		// context.AfterFunc goroutine and nothing a test can observe says
		// it has run, so only a production seam could replace this sleep.
		// A slow runner can only make the test miss the race it aims at
		// (a false pass), never fail it: the reply is held by the gate.
		time.Sleep(50 * time.Millisecond)
	})
	if _, err := c.Status(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	close(gate) // the reply leaves only after the caller saw the cancel
	o := h.waitDone(t, 3*time.Second)
	if o.err != nil || o.r.Type != 0x81 {
		t.Fatalf("done got (%+v, %v), want the STATUS reply", o.r, o.err)
	}
	h.requireDoneOnce(t, c)
}

// R28a with R47 (Go reviewer round 7 item 41): the first EXECUTE's reply
// comes after the client timeout, so ExecuteUntil sees ErrLate and sends
// the same bytes again; the second reply comes in time and is returned.
// The OnSent hook hears both replies, the late one too, each once.
func TestExecuteUntilResendAfterLate(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	f := newFake(t, gated(validExecuteFrame(t), gate), write(validExecuteFrame(t)))
	h := newHookRec()
	c := lateClient(t, f.dir, 100*time.Millisecond, 3*time.Second, h)
	var (
		mu     sync.Mutex
		sleeps []time.Duration
		once   sync.Once
	)
	// The backoff sleep is where ExecuteUntil has seen the first ErrLate:
	// release the late reply there, and do not wait the real backoff.
	c.SetClock(time.Now, func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		sleeps = append(sleeps, d)
		mu.Unlock()
		once.Do(func() { close(gate) })
		return ctx.Err()
	})
	env := requestFor(ipc.TypeExecute)
	r, err := c.ExecuteUntil(context.Background(), env, time.Now().Add(time.Minute))
	if err != nil || r.Type != 0x82 || r.Signed == nil {
		t.Fatalf("ExecuteUntil = (%+v, %v), want the second, timely EXECUTE reply", r, err)
	}
	c.Wait() // the late read has ended too
	mu.Lock()
	got := append([]time.Duration(nil), sleeps...)
	mu.Unlock()
	if len(got) != 1 || got[0] != ipc.RetryFirst {
		t.Fatalf("backoff sleeps %v, want exactly one of %v (one re-send after ErrLate)", got, ipc.RetryFirst)
	}
	sent, done := h.counts()
	if sent != 2 || done != 2 {
		t.Fatalf("OnSent %d, done %d; want 2 and 2: the late reply must reach the hook too", sent, done)
	}
	h.mu.Lock()
	outs := append([]outcome(nil), h.done...)
	h.mu.Unlock()
	for i, o := range outs {
		if o.err != nil || o.r.Type != 0x82 || o.r.Signed == nil {
			t.Fatalf("done %d got (%+v, %v), want a signed EXECUTE reply", i, o.r, o.err)
		}
	}
	recs := f.Records()
	if len(recs) != 2 || !bytes.Equal(recs[0].payload, recs[1].payload) || !bytes.Equal(recs[0].payload, env) {
		t.Fatalf("executor saw %d requests; want the same envelope bytes twice", len(recs))
	}
}

// R28a item 1 (Go reviewer round 7 item 41): a peer that writes the reply
// one byte at a time, each gap far below the deadline, cannot stretch the
// read. The read ends at the absolute LATE_REPLY_LIMIT deadline, the hook
// hears one error and no reply, and the whole read is bounded.
func TestLateTricklingPeer(t *testing.T) {
	t.Parallel()
	const (
		timeout, extra = 100 * time.Millisecond, 300 * time.Millisecond
		gap            = 40 * time.Millisecond // a tenth of the limit
		slack          = 2 * time.Second
	)
	for _, tc := range []struct {
		name  string
		typ   ipc.Type
		frame func(testing.TB) []byte
	}{
		{"STATUS", ipc.TypeStatus, validStatusFrame},
		{"EXECUTE", ipc.TypeExecute, validExecuteFrame},
		{"INSTALL_MANIFEST", ipc.TypeInstallManifest, validTrustFrame},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fr := tc.frame(t)
			// The trickle must last far past the bound checked below, or a
			// read that follows the trickle would pass too.
			if total := time.Duration(len(fr)) * gap; total < 2*(timeout+extra+slack) {
				t.Fatalf("fixture: a %d-byte frame trickles in %v, too short to tell the deadline apart", len(fr), total)
			}
			f := newFake(t, trickled(fr, gap))
			h := newHookRec()
			c := lateClient(t, f.dir, timeout, extra, h)
			start := time.Now()
			if _, err := lateCall(context.Background(), c, tc.typ); !errors.Is(err, ipc.ErrLate) {
				t.Fatalf("caller err = %v, want ErrLate", err)
			}
			o := h.waitDone(t, timeout+extra+slack)
			if o.err == nil || o.r.Type != 0 {
				t.Fatalf("done got (%+v, %v), want an error and no reply", o.r, o.err)
			}
			if el := o.at.Sub(start); el < timeout+extra || el > timeout+extra+slack {
				t.Fatalf("read ended after %v, want at the deadline %v (slack %v): trickling extended it", el, timeout+extra, slack)
			}
			h.requireDoneOnce(t, c)
		})
	}
}

// --- InstallManifestAwait (issue #133 security review HIGH) ----------------
//
// The dispatcher's INSTALL_MANIFEST must not give up at the client
// timeout: a late answer (INSTALLED) would reach the relay while the
// dispatcher, having seen ErrLate, sent the manifest again after it was
// accepted (R33). InstallManifestAwait keeps waiting for the in-flight
// read, bounded by the absolute LATE_REPLY_LIMIT deadline, and never
// returns ErrLate.

// releaseAfter closes gate once d has passed since start. Waiting longer
// on a slow runner only delays the reply further past the timeout, which
// is the case under test, so this cannot fail a correct client.
func releaseAfter(gate chan struct{}, start time.Time, d time.Duration) {
	go func() {
		time.Sleep(time.Until(start.Add(d)))
		close(gate)
	}()
}

// A reply held until well after the trust timeout is returned, with a nil
// error, and the hook hears it exactly once.
func TestInstallManifestAwaitReturnsLateReply(t *testing.T) {
	t.Parallel()
	const timeout, extra = 100 * time.Millisecond, 3 * time.Second
	gate := make(chan struct{})
	f := newFake(t, gated(validTrustFrame(t), gate))
	h := newHookRec()
	c := lateClient(t, f.dir, timeout, extra, h)
	start := time.Now()
	releaseAfter(gate, start, timeout+300*time.Millisecond)
	r, err := c.InstallManifestAwait(context.Background(), requestFor(ipc.TypeInstallManifest))
	if err != nil || r.Type != 0x85 || r.Signed == nil {
		t.Fatalf("InstallManifestAwait = (%+v, %v), want the late signed INSTALL_MANIFEST reply and no error", r, err)
	}
	if el := time.Since(start); el < timeout {
		t.Fatalf("returned after %v, before the timeout %v: the reply was not late", el, timeout)
	}
	h.requireDoneOnce(t, c)
	h.mu.Lock()
	o := h.done[0]
	h.mu.Unlock()
	if o.err != nil || o.r.Type != 0x85 {
		t.Fatalf("hook heard (%+v, %v), want the same reply", o.r, o.err)
	}
}

// A timely reply is returned as by InstallManifest (happy path).
func TestInstallManifestAwaitTimely(t *testing.T) {
	t.Parallel()
	f := newFake(t, write(validTrustFrame(t)))
	h := newHookRec()
	c := lateClient(t, f.dir, 2*time.Second, time.Second, h)
	doc := requestFor(ipc.TypeInstallManifest)
	r, err := c.InstallManifestAwait(context.Background(), doc)
	if err != nil || r.Type != 0x85 {
		t.Fatalf("InstallManifestAwait = (%+v, %v), want the reply", r, err)
	}
	h.requireDoneOnce(t, c)
	if recs := f.Records(); len(recs) != 1 || recs[0].header[1] != byte(ipc.TypeInstallManifest) || !bytes.Equal(recs[0].payload, doc) {
		t.Fatalf("executor saw %d requests; want one INSTALL_MANIFEST with the document unchanged (R19)", len(recs))
	}
}

// No late reply: the executor closing after the timeout, or staying
// silent past the limit, gives an error that is "executor unavailable"
// but never ErrLate (the dispatcher re-sends only then), bounded by the
// limit; the hook hears one error.
func TestInstallManifestAwaitLateClose(t *testing.T) {
	t.Parallel()
	const timeout, extra = 100 * time.Millisecond, 400 * time.Millisecond
	for _, tc := range []struct {
		name   string
		silent bool
	}{
		{"executor closes after the timeout", false},
		{"silent past the limit", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gate := make(chan struct{})
			s := step{mode: modeClose, gate: gate}
			if tc.silent {
				s = stallAfter(nil)
			}
			f := newFake(t, s)
			h := newHookRec()
			c := lateClient(t, f.dir, timeout, extra, h)
			start := time.Now()
			if !tc.silent {
				releaseAfter(gate, start, timeout+150*time.Millisecond)
			}
			_, err := c.InstallManifestAwait(context.Background(), requestFor(ipc.TypeInstallManifest))
			el := time.Since(start)
			if !errors.Is(err, ipc.ErrUnavailable) || errors.Is(err, ipc.ErrLate) {
				t.Fatalf("err = %v, want ErrUnavailable and not ErrLate", err)
			}
			if el < timeout || el > timeout+extra+2*time.Second {
				t.Fatalf("returned after %v, want after the timeout %v and about the limit %v at most", el, timeout, timeout+extra)
			}
			if tc.silent && el < timeout+extra {
				t.Fatalf("returned after %v, before the limit %v, with the executor silent", el, timeout+extra)
			}
			h.requireDoneOnce(t, c)
		})
	}
}

// A peer trickling the reply cannot stretch the wait: InstallManifestAwait
// returns at the absolute deadline with ErrUnavailable (not ErrLate).
func TestInstallManifestAwaitTrickle(t *testing.T) {
	t.Parallel()
	const (
		timeout, extra = 100 * time.Millisecond, 300 * time.Millisecond
		gap            = 40 * time.Millisecond
		slack          = 2 * time.Second
	)
	fr := validTrustFrame(t)
	if total := time.Duration(len(fr)) * gap; total < 2*(timeout+extra+slack) {
		t.Fatalf("fixture: a %d-byte frame trickles in %v, too short to tell the deadline apart", len(fr), total)
	}
	f := newFake(t, trickled(fr, gap))
	h := newHookRec()
	c := lateClient(t, f.dir, timeout, extra, h)
	start := time.Now()
	_, err := c.InstallManifestAwait(context.Background(), requestFor(ipc.TypeInstallManifest))
	el := time.Since(start)
	if !errors.Is(err, ipc.ErrUnavailable) || errors.Is(err, ipc.ErrLate) {
		t.Fatalf("err = %v, want ErrUnavailable and not ErrLate", err)
	}
	if el < timeout+extra || el > timeout+extra+slack {
		t.Fatalf("returned after %v, want at the deadline %v (slack %v): trickling extended it", el, timeout+extra, slack)
	}
	h.requireDoneOnce(t, c)
}

// A ctx cancelled while waiting (before or after the client timeout) ends
// the caller's wait with ctx.Err() at once; the read goes on and its
// reply still reaches the hook once (R28a).
func TestInstallManifestAwaitCtxCancel(t *testing.T) {
	t.Parallel()
	const timeout, extra = 100 * time.Millisecond, 3 * time.Second
	for _, tc := range []struct {
		name  string
		after time.Duration // cancel this long after the call
	}{
		{"cancelled before the timeout", timeout / 4},
		{"cancelled after the timeout", timeout + 200*time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gate := make(chan struct{})
			f := newFake(t, gated(validTrustFrame(t), gate))
			h := newHookRec()
			c := lateClient(t, f.dir, timeout, extra, h)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			cancelled := make(chan time.Time, 1)
			time.AfterFunc(tc.after, func() { cancelled <- time.Now(); cancel() })
			_, err := c.InstallManifestAwait(ctx, requestFor(ipc.TypeInstallManifest))
			back := time.Now()
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
			if at := <-cancelled; back.Sub(at) > time.Second {
				t.Fatalf("returned %v after the cancel, want at once (the limit is %v away)", back.Sub(at), extra)
			}
			if _, n := h.counts(); n != 0 {
				t.Fatal("done called before the reply: the cancel aborted the read")
			}
			close(gate)
			o := h.waitDone(t, 3*time.Second)
			if o.err != nil || o.r.Type != 0x85 {
				t.Fatalf("done got (%+v, %v), want the INSTALL_MANIFEST reply", o.r, o.err)
			}
			h.requireDoneOnce(t, c)
		})
	}
}

// Same §4.2 limits as InstallManifest: an empty or oversize document is
// ErrRequest and nothing is dialled; MAX_MANIFEST_BYTES itself is sent.
func TestInstallManifestAwaitLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		doc  []byte
		ok   bool
	}{
		{"nil", nil, false},
		{"empty", []byte{}, false},
		{"MAX_MANIFEST_BYTES+1", bytes.Repeat([]byte{0x4d}, ipc.MaxManifestBytes+1), false},
		{"1 MiB", bytes.Repeat([]byte{0x4d}, 1<<20), false},
		{"MAX_MANIFEST_BYTES", bytes.Repeat([]byte{0x4d}, ipc.MaxManifestBytes), true},
		{"1 byte", []byte{0x4d}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(validTrustFrame(t)))
			c := lateClient(t, f.dir, 2*time.Second, time.Second, nil)
			_, err := c.InstallManifestAwait(context.Background(), tc.doc)
			if tc.ok {
				if err != nil {
					t.Fatalf("err = %v, want the reply", err)
				}
				return
			}
			if !errors.Is(err, ipc.ErrRequest) {
				t.Fatalf("err = %v, want ErrRequest", err)
			}
			if f.conns() != 0 {
				t.Fatalf("%d connections for a refused request, want none", f.conns())
			}
		})
	}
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
