package agent_test

// Attack and failure tests for the delivery dispatcher (issue #63):
// agent-api R21 (acknowledge what is queued), R22 (opaque, identical
// bytes), R23 (advisory checks, one EXECUTE at a time, no re-forward after
// a signed reply), R24 (trust documents, M2 manifest only), R25 (status
// challenges), R27 (queue bounds), executor-ipc R47. Written before the
// implementation; they fail against the stubs.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// call is one request the fake executor received.
type call struct {
	op   string // "execute", "until", "manifest"
	b    []byte
	stop time.Time
}

// fakeExec is the dispatcher's Executor. Each request blocks while gate
// is set, then answers with reply(op, n) for the n-th request (from 0).
type fakeExec struct {
	mu        sync.Mutex
	calls     []call
	active    int
	maxActive int
	gate      chan struct{} // nil: answer at once
	reply     func(op string, n int) (ipc.Reply, error)
}

func (f *fakeExec) do(ctx context.Context, op string, b []byte, stop time.Time) (ipc.Reply, error) {
	f.mu.Lock()
	n := len(f.calls)
	f.calls = append(f.calls, call{op: op, b: append([]byte(nil), b...), stop: stop})
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	gate, reply := f.gate, f.reply
	f.mu.Unlock()
	defer func() { f.mu.Lock(); f.active--; f.mu.Unlock() }()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return ipc.Reply{}, ctx.Err()
		}
	}
	if reply == nil {
		return signedReplyFor(op), nil
	}
	return reply(op, n)
}

func (f *fakeExec) Execute(ctx context.Context, b []byte) (ipc.Reply, error) {
	return f.do(ctx, "execute", b, time.Time{})
}

func (f *fakeExec) ExecuteUntil(ctx context.Context, b []byte, stop time.Time) (ipc.Reply, error) {
	return f.do(ctx, "until", b, stop)
}

// InstallManifestAwait is the dispatcher's INSTALL_MANIFEST (issue #133
// security review): it waits for a late reply instead of returning
// ErrLate, so an answer that comes after the client timeout ends the
// re-sends. Its calls are the "manifest" ones.
func (f *fakeExec) InstallManifestAwait(ctx context.Context, b []byte) (ipc.Reply, error) {
	return f.do(ctx, "manifest", b, time.Time{})
}

// InstallManifest is the non-waiting step. The dispatcher must never use
// it (a late answer would be missed and the manifest sent again after
// acceptance, against R33); its calls are recorded apart as
// "manifest-noawait" so a test can prove that.
func (f *fakeExec) InstallManifest(ctx context.Context, b []byte) (ipc.Reply, error) {
	return f.do(ctx, "manifest-noawait", b, time.Time{})
}

func (f *fakeExec) snapshot() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), f.calls...)
}

// envelopeCalls are the EXECUTE requests, whichever method sent them.
func (f *fakeExec) envelopeCalls() []call {
	var out []call
	for _, c := range f.snapshot() {
		if c.op == "execute" || c.op == "until" {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeExec) manifestCalls() []call {
	var out []call
	for _, c := range f.snapshot() {
		if c.op == "manifest" {
			out = append(out, c)
		}
	}
	return out
}

func signedReplyFor(op string) ipc.Reply {
	t := byte(0x82)
	if op == "manifest" {
		t = 0x85
	}
	return ipc.Reply{Type: t, Signed: []byte("FAKE-SIGNED-CONTAINER")}
}

// fakeStatus is the dispatcher's StatusRequester.
type fakeStatus struct {
	mu    sync.Mutex
	sent  [][]byte
	reply bool
}

func (s *fakeStatus) Request(_ context.Context, ch []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, append([]byte(nil), ch...))
	return s.reply
}

func (s *fakeStatus) all() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.sent...)
}

// clock is a settable time source for DispatchConfig.Now.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type dispatchFix struct {
	d     *agent.Dispatcher
	exec  *fakeExec
	st    *fakeStatus
	out   *sink
	clk   *clock
	full  func() bool
	fullV bool
	mu    sync.Mutex
}

func newDispatch(t *testing.T, exec *fakeExec, run bool) *dispatchFix {
	t.Helper()
	fx := &dispatchFix{exec: exec, st: &fakeStatus{reply: true}, out: newSink(),
		clk: &clock{now: time.Unix(fwdExpires-100, 0)}}
	fx.full = func() bool { fx.mu.Lock(); defer fx.mu.Unlock(); return fx.fullV }
	fx.d = agent.NewDispatcher(agent.DispatchConfig{
		Executor: exec, Status: fx.st, ServerID: fwdServerA,
		Enqueue: fx.out.enqueue, OutboxFull: fx.full, Now: fx.clk.Now, Log: discard(),
	})
	if run {
		go fx.d.Run(runCtx(t))
	}
	return fx
}

func (fx *dispatchFix) setFull(v bool) { fx.mu.Lock(); fx.fullV = v; fx.mu.Unlock() }

func mustAccept(t *testing.T, d *agent.Dispatcher, c *agentapiv1.DeliveryContent) {
	t.Helper()
	if err := d.Accept(c); err != nil {
		t.Fatalf("Accept: %v, want nil (R21)", err)
	}
}

// waitCalls waits until cond holds or d passes.
func waitCalls(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// R27, R21: the 17th queued envelope is refused (not acknowledged).
func TestDispatchEnvelopeQueueBound(t *testing.T) {
	t.Parallel()
	fx := newDispatch(t, &fakeExec{}, false) // not running: nothing leaves the queue
	for i := range agent.EnvelopeQueue {
		mustAccept(t, fx.d, envDelivery(envelope(t, i, nil)))
	}
	if err := fx.d.Accept(envDelivery(envelope(t, agent.EnvelopeQueue, nil))); !errors.Is(err, agent.ErrQueueFull) {
		t.Fatalf("envelope %d: Accept = %v, want ErrQueueFull", agent.EnvelopeQueue+1, err)
	}
}

// R27, R21: the 9th queued status request is refused.
func TestDispatchStatusQueueBound(t *testing.T) {
	t.Parallel()
	fx := newDispatch(t, &fakeExec{}, false)
	for i := range agent.StatusQueue {
		mustAccept(t, fx.d, statusReq(challenge(byte(0x10+i)))) // #nosec G115 -- i < 8
	}
	if err := fx.d.Accept(statusReq(challenge(0x7f))); !errors.Is(err, agent.ErrQueueFull) {
		t.Fatalf("status request %d: Accept = %v, want ErrQueueFull", agent.StatusQueue+1, err)
	}
}

// R23, R34, action-envelope R6: expired, wrong host or oversized
// envelopes are acknowledged, not forwarded, and reported with the
// SHA-256 of the exact bytes.
func TestDispatchAdvisoryNotForwarded(t *testing.T) {
	t.Parallel()
	expired := envelope(t, 0, func(b *wardenv1.EnvelopeBody) {
		b.ExpiresAt = fwdExpires - 100 - fwdMaxSkew - 1
		b.CreatedAt = b.ExpiresAt - 300
	})
	wrong := envelope(t, 0, func(b *wardenv1.EnvelopeBody) { b.TargetServerId = fwdServerB })
	big := bytes.Repeat([]byte{0xff}, fwdMaxEnv+1)
	cases := []struct {
		name string
		b    []byte
		want agentapiv1.AdvisoryReason
	}{
		{"expired", expired, agentapiv1.AdvisoryReason_ADVISORY_REASON_NOT_FORWARDED_EXPIRED},
		{"wrong host", wrong, agentapiv1.AdvisoryReason_ADVISORY_REASON_NOT_FORWARDED_WRONG_HOST},
		{"oversized", big, agentapiv1.AdvisoryReason_ADVISORY_REASON_NOT_FORWARDED_OVERSIZED},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{}
			fx := newDispatch(t, exec, true)
			mustAccept(t, fx.d, envDelivery(tc.b))
			got := fx.out.waitLen(t, 1, 2*time.Second)
			a := got[0].GetEnvelopeAdvisory()
			sum := sha256.Sum256(tc.b)
			if a.GetReason() != tc.want || !bytes.Equal(a.GetEnvelopeSha256(), sum[:]) || a.LastIpcRefusal != nil {
				t.Fatalf("advisory %v, want reason %v and sha256 %x", a, tc.want, sum)
			}
			time.Sleep(50 * time.Millisecond)
			if n := len(exec.envelopeCalls()); n != 0 {
				t.Fatalf("%d EXECUTE requests for a %s envelope", n, tc.name)
			}
		})
	}
}

// R22, R23, executor-ipc R47: forwarded bytes are identical, with stop =
// expires_at + MAX_SKEW, and only one EXECUTE is in flight at a time.
func TestDispatchForwardIdenticalOneAtATime(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	exec := &fakeExec{gate: gate}
	fx := newDispatch(t, exec, true)
	envs := [][]byte{envelope(t, 1, nil), envelope(t, 2, nil), envelope(t, 3, nil)}
	for _, e := range envs {
		mustAccept(t, fx.d, envDelivery(e))
	}
	waitCalls(t, "first EXECUTE", 2*time.Second, func() bool { return len(exec.envelopeCalls()) == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := len(exec.envelopeCalls()); n != 1 {
		t.Fatalf("%d EXECUTE requests in flight, want 1", n)
	}
	close(gate)
	waitCalls(t, "three EXECUTEs", 2*time.Second, func() bool { return len(exec.envelopeCalls()) == 3 })
	exec.mu.Lock()
	maxActive := exec.maxActive
	exec.mu.Unlock()
	if maxActive != 1 {
		t.Fatalf("%d EXECUTE requests concurrently, want 1", maxActive)
	}
	for i, c := range exec.envelopeCalls() {
		if !bytes.Equal(c.b, envs[i]) {
			t.Fatalf("EXECUTE %d: bytes differ from the delivered envelope (R22)", i)
		}
		if c.op == "until" && !c.stop.Equal(time.Unix(fwdExpires+fwdMaxSkew, 0)) {
			t.Fatalf("EXECUTE %d: stop %v, want expires_at + MAX_SKEW", i, c.stop)
		}
	}
}

// R23, executor-ipc R47, agent-api §4.6: re-sends ending in ErrNotDelivered
// give NOT_DELIVERED_EXECUTOR_UNAVAILABLE with the last IPC refusal.
func TestDispatchNotDelivered(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{reply: func(string, int) (ipc.Reply, error) {
		return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY), ipc.ErrNotDelivered
	}}
	fx := newDispatch(t, exec, true)
	e := envelope(t, 0, nil)
	mustAccept(t, fx.d, envDelivery(e))
	a := fx.out.waitLen(t, 1, 2*time.Second)[0].GetEnvelopeAdvisory()
	sum := sha256.Sum256(e)
	if a.GetReason() != agentapiv1.AdvisoryReason_ADVISORY_REASON_NOT_DELIVERED_EXECUTOR_UNAVAILABLE ||
		!bytes.Equal(a.GetEnvelopeSha256(), sum[:]) ||
		a.LastIpcRefusal == nil || a.GetLastIpcRefusal() != wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY {
		t.Fatalf("advisory %v, want NOT_DELIVERED with last_ipc_refusal BUSY", a)
	}
}

// R21, R23: a duplicate of a queued envelope is acknowledged but forwarded
// once; after a signed reply the same bytes are not forwarded again.
func TestDispatchNoDuplicateForward(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	exec := &fakeExec{gate: gate}
	fx := newDispatch(t, exec, true)
	first, held := envelope(t, 1, nil), envelope(t, 2, nil)
	mustAccept(t, fx.d, envDelivery(first))
	waitCalls(t, "first EXECUTE", 2*time.Second, func() bool { return len(exec.envelopeCalls()) == 1 })
	mustAccept(t, fx.d, envDelivery(held))
	mustAccept(t, fx.d, envDelivery(held)) // duplicate while held
	close(gate)
	waitCalls(t, "second EXECUTE", 2*time.Second, func() bool { return len(exec.envelopeCalls()) >= 2 })
	mustAccept(t, fx.d, envDelivery(first)) // after its signed reply
	time.Sleep(150 * time.Millisecond)
	calls := exec.envelopeCalls()
	if len(calls) != 2 || !bytes.Equal(calls[0].b, first) || !bytes.Equal(calls[1].b, held) {
		t.Fatalf("%d EXECUTE requests, want exactly first then held, each once", len(calls))
	}
}

// R24, R36: a manifest over MAX_MANIFEST_BYTES is acknowledged, never
// forwarded, and reported with its kind and size.
func TestDispatchManifestOversize(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{}
	fx := newDispatch(t, exec, true)
	doc := bytes.Repeat([]byte{0x6d}, fwdMaxTrust+1)
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, doc))
	o := fx.out.waitLen(t, 1, 2*time.Second)[0].GetTrustDocumentOversize()
	if o.GetKind() != wardenv1.TrustKind_TRUST_KIND_MANIFEST || o.GetReceivedSize() != uint32(len(doc)) { // #nosec G115 -- small test size
		t.Fatalf("oversize report %v, want MANIFEST %d", o, len(doc))
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(exec.manifestCalls()); n != 0 {
		t.Fatalf("%d INSTALL_MANIFEST requests for an oversized manifest", n)
	}
}

// R24, R27: one pending document per kind; a newer one replaces an older
// pending one (never sent).
func TestDispatchManifestReplacesPending(t *testing.T) {
	t.Parallel()
	gate := make(chan struct{})
	exec := &fakeExec{gate: gate}
	fx := newDispatch(t, exec, true)
	a, b, c := []byte("FAKE-MANIFEST-A"), []byte("FAKE-MANIFEST-B"), []byte("FAKE-MANIFEST-C")
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, a))
	waitCalls(t, "first INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) == 1 })
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, b))
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, c))
	close(gate)
	waitCalls(t, "second INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) >= 2 })
	time.Sleep(100 * time.Millisecond)
	calls := exec.manifestCalls()
	if len(calls) != 2 || !bytes.Equal(calls[0].b, a) || !bytes.Equal(calls[1].b, c) {
		t.Fatalf("INSTALL_MANIFEST sent %d times; want A then C (B replaced)", len(calls))
	}
}

// R24, executor-ipc R47: an IPC refusal is not an answer; the pending
// manifest is sent again with backoff, byte for byte.
func TestDispatchManifestRefusalRetried(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
		if n == 0 {
			return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED), nil
		}
		return signedReplyFor("manifest"), nil
	}}
	fx := newDispatch(t, exec, true)
	doc := []byte("FAKE-MANIFEST-RETRY")
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, doc))
	waitCalls(t, "first INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) >= 1 })
	start := time.Now()
	// No backoff seam on the Dispatcher: wait for the real first step
	// (ipc.RetryFirst, 1 s).
	waitCalls(t, "re-sent INSTALL_MANIFEST", ipc.RetryFirst+2*time.Second, func() bool { return len(exec.manifestCalls()) >= 2 })
	if el := time.Since(start); el < ipc.RetryFirst/2 {
		t.Fatalf("re-sent after %v: no backoff", el)
	}
	time.Sleep(100 * time.Millisecond)
	calls := exec.manifestCalls()
	if len(calls) != 2 || !bytes.Equal(calls[1].b, doc) {
		t.Fatalf("%d INSTALL_MANIFEST requests; want 2 with the same bytes (stops after the signed answer)", len(calls))
	}
}

// R24, executor-ipc R47 (M2: no trust document but INSTALL_MANIFEST): a
// KEYSET, CATALOG or CONTROLPLANE_CA delivery is never sent.
func TestDispatchOtherTrustKindsNotSent(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{}
	fx := newDispatch(t, exec, true)
	for _, k := range []wardenv1.TrustKind{wardenv1.TrustKind_TRUST_KIND_KEYSET, wardenv1.TrustKind_TRUST_KIND_CATALOG, wardenv1.TrustKind_TRUST_KIND_CONTROLPLANE_CA} {
		mustAccept(t, fx.d, trustDelivery(k, []byte("FAKE-TRUST-DOC")))
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(exec.snapshot()); n != 0 {
		t.Fatalf("%d executor requests for non-manifest trust documents in M2", n)
	}
}

// R25: the challenge is passed unchanged, at once, and never sent twice in
// the process lifetime.
func TestDispatchStatusChallengeOnce(t *testing.T) {
	t.Parallel()
	fx := newDispatch(t, &fakeExec{}, true)
	ch := challenge(0xc4)
	mustAccept(t, fx.d, statusReq(ch))
	waitCalls(t, "STATUS", 2*time.Second, func() bool { return len(fx.st.all()) == 1 })
	fx.clk.add(10 * time.Minute)
	mustAccept(t, fx.d, statusReq(append([]byte(nil), ch...)))
	time.Sleep(100 * time.Millisecond)
	got := fx.st.all()
	if len(got) != 1 || !bytes.Equal(got[0], ch) {
		t.Fatalf("STATUS challenges %x, want exactly one %x", got, ch)
	}
}

// R25, R33, security review H3: at most 6 per minute (the 7th is
// acknowledged and dropped), and none while the outbox is full; every drop
// returns nil from Accept.
func TestDispatchStatusRateAndOutboxFull(t *testing.T) {
	t.Parallel()
	fx := newDispatch(t, &fakeExec{}, true)
	for i := range agent.StatusRequestsPerMin + 1 {
		mustAccept(t, fx.d, statusReq(challenge(byte(0x20+i)))) // #nosec G115 -- i < 7
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	if n := len(fx.st.all()); n != agent.StatusRequestsPerMin {
		t.Fatalf("%d STATUS requests within a minute, want %d", n, agent.StatusRequestsPerMin)
	}
	fx.clk.add(2 * time.Minute)
	fx.setFull(true)
	mustAccept(t, fx.d, statusReq(challenge(0x40)))
	time.Sleep(150 * time.Millisecond)
	if n := len(fx.st.all()); n != agent.StatusRequestsPerMin {
		t.Fatalf("STATUS sent while the outbox is full (%d requests)", n)
	}
	fx.setFull(false)
	mustAccept(t, fx.d, statusReq(challenge(0x41)))
	waitCalls(t, "STATUS after the outbox drained", 2*time.Second, func() bool { return len(fx.st.all()) == agent.StatusRequestsPerMin+1 })
	if got := fx.st.all(); !bytes.Equal(got[len(got)-1], challenge(0x41)) {
		t.Fatal("a dropped challenge was sent later")
	}
}
