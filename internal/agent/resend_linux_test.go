package agent_test

// Attack and failure tests for issue #133 (Go reviewer round 7 item 40):
// agent-api R24 "a manifest handoff that timed out is not a refusal: the
// agent sends the same manifest again ... with that backoff, and stops
// only on a definitive refusal of those bytes ... or once a manifest is
// accepted", and signing-and-updates R33 "a handoff that timed out is not
// finished and is sent again". Rulings (Nofal, 2026-12-30): any executor
// answer, signed or unsigned, accepted or not, ends the re-sends (each
// reaches the relay through ipc OnSent); ErrLate, ErrUnavailable and an
// IPC protocol refusal are not answers; ErrStopping ends runTrust without
// a re-send; a newer control-plane manifest replaces a pending one,
// including the bundle manifest left unanswered at start.
//
// The backoff sleep is replaced (Dispatcher.SetSleep), so no test waits a
// real R47 second. Written before the implementation: they fail to compile
// until Dispatcher.pendBundle and ExecutorLink.Pending exist.

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/agent/controlplane"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// backoff records every R47 wait runTrust asks for and returns at once.
type backoff struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (b *backoff) sleep(ctx context.Context, d time.Duration) error {
	b.mu.Lock()
	b.waits = append(b.waits, d)
	b.mu.Unlock()
	return ctx.Err()
}

func (b *backoff) all() []time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]time.Duration(nil), b.waits...)
}

// startDispatch is newDispatch with the backoff replaced; before runs
// after construction and before Run (as ExecutorLink.connect does).
func startDispatch(t *testing.T, exec *fakeExec, bo *backoff, before func(*agent.Dispatcher)) *dispatchFix {
	t.Helper()
	fx := newDispatch(t, exec, false)
	fx.d.SetSleep(bo.sleep)
	if before != nil {
		before(fx.d)
	}
	go fx.d.Run(runCtx(t))
	return fx
}

// requireIdleThenProbe proves that after n INSTALL_MANIFEST calls nothing
// more is pending or re-sent: a probe manifest accepted now must be the
// very next call (index n), and the last one. A dispatcher still re-sending
// an earlier document would have sent it first. The probe is answered by
// the fake (every caller's reply func answers past the failing calls).
func requireIdleThenProbe(t *testing.T, fx *dispatchFix, exec *fakeExec, n int) {
	t.Helper()
	if p := fx.d.PendingManifest(); p != nil {
		t.Fatalf("a manifest of %d bytes is still pending after the answer", len(p))
	}
	probe := []byte("FAKE-MANIFEST-PROBE")
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, probe))
	waitCalls(t, "the probe INSTALL_MANIFEST", 2*time.Second, func() bool {
		return len(exec.manifestCalls()) >= n+1 && fx.d.PendingManifest() == nil
	})
	calls := exec.manifestCalls()
	if len(calls) != n+1 || !bytes.Equal(calls[n].b, probe) {
		t.Fatalf("after the answer: %d INSTALL_MANIFEST calls, want %d ending with the probe; an earlier manifest was sent again", len(calls), n+1)
	}
}

// trustAnswer is an executor answer to INSTALL_MANIFEST with result r,
// signed (field 1) or as an unsigned body (field 2, executor-ipc R31).
func trustAnswer(t testing.TB, r wardenv1.TrustInstallResult, signed bool) ipc.Reply {
	t.Helper()
	body := fwdMarshal(t, &wardenv1.TrustInstallResultBody{
		FormatVersion:  1,
		ServerId:       fwdServerA,
		Kind:           wardenv1.TrustKind_TRUST_KIND_MANIFEST,
		Result:         r,
		ReceivedAt:     1,
		SignedAt:       2,
		ResultSequence: 7,
		BootId:         bootID(0x33),
	})
	rep := ipc.Reply{Type: byte(ipc.TypeInstallManifest) | 0x80}
	if signed {
		rep.Signed = container(t, body)
	} else {
		rep.UnsignedBody = body
	}
	return rep
}

// answers are every executor answer the rulings name; each one ends the
// re-sends.
var answers = []struct {
	name   string
	result wardenv1.TrustInstallResult
	signed bool
}{
	{"signed INSTALLED", wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_INSTALLED, true},
	{"signed NO_CHANGE", wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_NO_CHANGE, true},
	{"signed MANIFEST_INVALID", wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_MANIFEST_INVALID, true},
	{"signed MANIFEST_ROLLBACK", wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_MANIFEST_ROLLBACK, true},
	{"signed SEQUENCE_CONFLICT", wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_SEQUENCE_CONFLICT, true},
	{"unsigned MANIFEST_INVALID", wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_MANIFEST_INVALID, false},
	{"unsigned SEQUENCE_CONFLICT", wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_SEQUENCE_CONFLICT, false},
}

// R24 (issue #133 rulings): after one timed-out handoff, any executor
// answer, accepted or not, signed or not, ends the re-sends: exactly two
// calls, one backoff step, nothing pending.
func TestDispatchManifestAnswerEndsResends(t *testing.T) {
	t.Parallel()
	for _, a := range answers {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
				if n == 0 {
					return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrLate)
				}
				return trustAnswer(t, a.result, a.signed), nil
			}}
			bo := &backoff{}
			fx := startDispatch(t, exec, bo, nil)
			doc := []byte("FAKE-MANIFEST-ANSWER")
			mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, doc))
			waitCalls(t, "the answered re-send", 2*time.Second, func() bool {
				return len(exec.manifestCalls()) >= 2 && fx.d.PendingManifest() == nil
			})
			if c := exec.manifestCalls(); !bytes.Equal(c[0].b, doc) || !bytes.Equal(c[1].b, doc) {
				t.Fatal("the re-send carried other bytes")
			}
			if got := bo.all(); len(got) != 1 {
				t.Fatalf("backoff waits %v, want exactly one (after the timeout, none after the answer)", got)
			}
			requireIdleThenProbe(t, fx, exec, 2)
		})
	}
}

// R24 (issue #133): an answer to the very first send ends it too: no
// backoff and no re-send, whatever the result.
func TestDispatchManifestFirstAnswerNotResent(t *testing.T) {
	t.Parallel()
	for _, a := range answers {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{reply: func(string, int) (ipc.Reply, error) { return trustAnswer(t, a.result, a.signed), nil }}
			bo := &backoff{}
			fx := startDispatch(t, exec, bo, nil)
			mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, []byte("FAKE-MANIFEST-ONCE")))
			waitCalls(t, "the answered INSTALL_MANIFEST", 2*time.Second, func() bool {
				return len(exec.manifestCalls()) >= 1 && fx.d.PendingManifest() == nil
			})
			requireIdleThenProbe(t, fx, exec, 1)
			if got := bo.all(); len(got) != 0 {
				t.Fatalf("backoff waits %v after an answer, want none", got)
			}
		})
	}
}

// R28a item 2 (issue #133 rulings): ErrStopping means the client takes no
// new request; runTrust ends without a backoff step or a re-send.
func TestDispatchManifestStoppingNotResent(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{reply: func(string, int) (ipc.Reply, error) {
		return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrStopping)
	}}
	bo := &backoff{}
	fx := startDispatch(t, exec, bo, nil)
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, []byte("FAKE-MANIFEST-STOPPING")))
	waitCalls(t, "INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) >= 1 })
	// A negative window: the backoff returns at once, so a wrong re-send
	// would happen within microseconds. A slow runner can only hide the
	// bug (a false pass), never fail a correct dispatcher.
	time.Sleep(100 * time.Millisecond)
	if n, w := len(exec.manifestCalls()), bo.all(); n != 1 || len(w) != 0 {
		t.Fatalf("after ErrStopping: %d INSTALL_MANIFEST calls and %d backoff waits; want 1 and none", n, len(w))
	}
}

// R33 (issue #133 security review HIGH): the dispatcher sends manifests
// only with InstallManifestAwait, which waits for a late reply. With the
// non-waiting InstallManifest a late INSTALLED would reach the relay while
// the dispatcher, having seen ErrLate, sends the manifest again after it
// was accepted, each time spending a result_sequence and a trust-reserve
// outbox file. Every path: first send, re-sends, PendBundle.
func TestDispatchManifestOnlyAwait(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
		switch n {
		case 0:
			return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrUnavailable)
		case 1:
			return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY), nil
		}
		return signedReplyFor("manifest"), nil
	}}
	fx := startDispatch(t, exec, &backoff{}, func(d *agent.Dispatcher) { d.PendBundle([]byte("FAKE-BUNDLE-MANIFEST-AWAIT")) })
	waitCalls(t, "an answered INSTALL_MANIFEST", 2*time.Second, func() bool {
		return len(exec.snapshot()) >= 3 && fx.d.PendingManifest() == nil
	})
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, []byte("FAKE-MANIFEST-AWAIT")))
	waitCalls(t, "the control-plane INSTALL_MANIFEST", 2*time.Second, func() bool {
		return len(exec.snapshot()) >= 4 && fx.d.PendingManifest() == nil
	})
	for i, c := range exec.snapshot() {
		if c.op != "manifest" {
			t.Fatalf("dispatcher request %d used %q; want only InstallManifestAwait", i, c.op)
		}
	}
}

// lockedBuf is a log sink safe to read while runTrust writes to it.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// Issue #133 security review MEDIUM: an IPC protocol refusal of a pending
// manifest is logged as a WARN once per distinct code, when it differs
// from the last one logged: re-sends every 30 s cannot flood the journal,
// and a change of cause is still seen.
func TestDispatchManifestRefusalLoggedOnce(t *testing.T) {
	t.Parallel()
	busy := wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY
	thr := wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED
	down := wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN
	for _, tc := range []struct {
		name  string
		codes []wardenv1.IpcRefusalCode
		want  []wardenv1.IpcRefusalCode // the WARN lines, in order
	}{
		{"three BUSY then THROTTLED", []wardenv1.IpcRefusalCode{busy, busy, busy, thr}, []wardenv1.IpcRefusalCode{busy, thr}},
		{"BUSY, THROTTLED, BUSY", []wardenv1.IpcRefusalCode{busy, thr, busy}, []wardenv1.IpcRefusalCode{busy, thr, busy}},
		{"one SHUTTING_DOWN", []wardenv1.IpcRefusalCode{down}, []wardenv1.IpcRefusalCode{down}},
		{"ten THROTTLED", []wardenv1.IpcRefusalCode{thr, thr, thr, thr, thr, thr, thr, thr, thr, thr}, []wardenv1.IpcRefusalCode{thr}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
				if n < len(tc.codes) {
					return refusal(tc.codes[n]), nil
				}
				return signedReplyFor("manifest"), nil
			}}
			buf := &lockedBuf{}
			d := agent.NewDispatcher(agent.DispatchConfig{
				Executor: exec, Status: &fakeStatus{}, ServerID: fwdServerA, Enqueue: newSink().enqueue,
				Log: slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})),
			})
			d.SetSleep((&backoff{}).sleep)
			go d.Run(runCtx(t))
			mustAccept(t, d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, []byte("FAKE-MANIFEST-REFUSED")))
			waitCalls(t, "the answered INSTALL_MANIFEST", 2*time.Second, func() bool {
				return len(exec.manifestCalls()) >= len(tc.codes)+1 && d.PendingManifest() == nil
			})
			var got []string
			for _, line := range strings.Split(buf.String(), "\n") {
				if !strings.Contains(line, "level=WARN") {
					continue
				}
				for _, c := range []wardenv1.IpcRefusalCode{busy, thr, down} {
					if strings.Contains(line, c.String()) {
						got = append(got, c.String())
					}
				}
			}
			var want []string
			for _, c := range tc.want {
				want = append(want, c.String())
			}
			if !slices.Equal(got, want) {
				t.Fatalf("refusal WARN lines %v, want %v (once per change of code)\nlog:\n%s", got, want, buf.String())
			}
			if strings.Contains(buf.String(), "FAKE-MANIFEST-REFUSED") {
				t.Fatal("the manifest document reached the log")
			}
		})
	}
}

// --- PendBundle: the bundle manifest left unanswered at start ---------------

// R33 (issue #133): the bundle manifest whose handoff at start got no
// answer becomes pending and is sent by the dispatcher, whether it is
// pended before Run (as connect does) or while Run is waiting.
func TestPendBundleSent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		beforeRun bool
	}{
		{"pended before Run", true},
		{"pended while Run waits", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{}
			doc := []byte("FAKE-BUNDLE-MANIFEST")
			fx := startDispatch(t, exec, &backoff{}, func(d *agent.Dispatcher) {
				if tc.beforeRun {
					d.PendBundle(doc)
				}
			})
			if !tc.beforeRun {
				fx.d.PendBundle(doc)
			}
			waitCalls(t, "the bundle INSTALL_MANIFEST", 2*time.Second, func() bool {
				return len(exec.manifestCalls()) >= 1 && fx.d.PendingManifest() == nil
			})
			if c := exec.manifestCalls(); !bytes.Equal(c[0].b, doc) {
				t.Fatal("the bundle manifest was not sent as pended")
			}
			requireIdleThenProbe(t, fx, exec, 1)
		})
	}
}

// R24 (issue #133): a control-plane manifest wins over the bundle one. If
// it is pending first, PendBundle changes nothing; if it is accepted after
// PendBundle, before the first send, it replaces the bundle manifest. In
// both cases the bundle manifest is never sent.
func TestPendBundleControlPlaneWins(t *testing.T) {
	t.Parallel()
	cp, bundle := []byte("FAKE-MANIFEST-CONTROL-PLANE"), []byte("FAKE-BUNDLE-MANIFEST")
	for _, tc := range []struct {
		name  string
		order func(t *testing.T, d *agent.Dispatcher)
	}{
		{"control plane pending first", func(t *testing.T, d *agent.Dispatcher) {
			mustAccept(t, d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, cp))
			d.PendBundle(bundle)
		}},
		{"control plane accepted after PendBundle", func(t *testing.T, d *agent.Dispatcher) {
			d.PendBundle(bundle)
			mustAccept(t, d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, cp))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{}
			// Run starts only after both are in place, so the order of the
			// two calls is all that decides.
			fx := startDispatch(t, exec, &backoff{}, func(d *agent.Dispatcher) { tc.order(t, d) })
			waitCalls(t, "INSTALL_MANIFEST", 2*time.Second, func() bool {
				return len(exec.manifestCalls()) >= 1 && fx.d.PendingManifest() == nil
			})
			if c := exec.manifestCalls(); !bytes.Equal(c[0].b, cp) {
				t.Fatal("the first INSTALL_MANIFEST is not the control-plane manifest")
			}
			requireIdleThenProbe(t, fx, exec, 1)
			for i, c := range exec.manifestCalls() {
				if bytes.Equal(c.b, bundle) {
					t.Fatalf("INSTALL_MANIFEST %d sent the bundle manifest although a control-plane one was pending", i)
				}
			}
		})
	}
}

// R33 (issue #133): a control-plane manifest accepted while the bundle
// manifest is in flight is pending; when the bundle one then gets an
// IPC refusal, the control-plane one is sent next and the bundle one never
// again.
func TestPendBundleInFlightReplaced(t *testing.T) {
	t.Parallel()
	hold := make(chan struct{})
	exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
		if n == 0 {
			<-hold
			return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY), nil
		}
		return signedReplyFor("manifest"), nil
	}}
	cp, bundle := []byte("FAKE-MANIFEST-CONTROL-PLANE"), []byte("FAKE-BUNDLE-MANIFEST")
	fx := startDispatch(t, exec, &backoff{}, func(d *agent.Dispatcher) { d.PendBundle(bundle) })
	waitCalls(t, "the bundle INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) == 1 })
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, cp))
	close(hold)
	waitCalls(t, "the control-plane INSTALL_MANIFEST", 2*time.Second, func() bool {
		return len(exec.manifestCalls()) >= 2 && fx.d.PendingManifest() == nil
	})
	if c := exec.manifestCalls(); !bytes.Equal(c[0].b, bundle) || !bytes.Equal(c[1].b, cp) {
		t.Fatal("want the bundle manifest, then the control-plane one")
	}
	requireIdleThenProbe(t, fx, exec, 2)
}

// Boundary (issue #133): PendBundle of nil or of an empty document pends
// nothing and sends nothing (an empty file is never handed, R33).
func TestPendBundleEmptyIgnored(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		doc  []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{}
			fx := newDispatch(t, exec, false)
			fx.d.SetSleep((&backoff{}).sleep)
			fx.d.PendBundle(tc.doc)
			if p := fx.d.PendingManifest(); p != nil {
				t.Fatalf("PendBundle(%s) left %d bytes pending, want nothing", tc.name, len(p))
			}
			go fx.d.Run(runCtx(t))
			requireIdleThenProbe(t, fx, exec, 0)
		})
	}
}

// Trust boundary (issue #133): PendBundle keeps its own copy. A caller
// changing its slice afterwards does not change the bytes sent (R22: the
// executor gets the exact document).
func TestPendBundleCopies(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{}
	doc := []byte("FAKE-BUNDLE-MANIFEST-COPY")
	want := bytes.Clone(doc)
	fx := startDispatch(t, exec, &backoff{}, func(d *agent.Dispatcher) {
		d.PendBundle(doc)
		for i := range doc {
			doc[i] = 'X'
		}
	})
	waitCalls(t, "the bundle INSTALL_MANIFEST", 2*time.Second, func() bool {
		return len(exec.manifestCalls()) >= 1 && fx.d.PendingManifest() == nil
	})
	if c := exec.manifestCalls(); !bytes.Equal(c[0].b, want) {
		t.Fatalf("sent %q, want the bytes as pended %q", c[0].b, want)
	}
}

// --- Serve: ExecutorLink.Pending ------------------------------------------

// R33 (issue #133): the bundle manifest startAndHand left pending
// (ExecutorLink.Pending) reaches the executor through the dispatcher once
// the stream is connected; with nothing pending, no INSTALL_MANIFEST.
func TestServeExecutorLinkPending(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		pending []byte
	}{
		{"bundle manifest pending", []byte("FAKE-BUNDLE-MANIFEST-SERVE")},
		{"nothing pending", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f, deps, _, _ := serveWithDrain(t, cancel)
			exec := &fakeExec{}
			r := newRelay(t, time.Hour, nil, nil)
			deps.OpenOutbox = func() (controlplane.Outbox, error) { f.rec.add("OpenOutbox"); return drainOutbox{s: newSink()}, nil }
			deps.Executor = func(context.Context, []byte, func() bool, *slog.Logger) agent.ExecutorLink {
				return agent.ExecutorLink{
					Available: func() bool { return true }, Client: exec, Status: &fakeStatus{}, Relay: r,
					Drain: func() { r.Flush() }, Pending: tc.pending,
				}
			}
			inner := deps.Connect
			deps.Connect = func(ctx context.Context, cfg controlplane.StreamConfig) error {
				if tc.pending != nil {
					// Hold the stream open until the dispatcher has sent
					// it (bounded), so stopping cannot race the send.
					deadline := time.Now().Add(2 * time.Second)
					for len(exec.manifestCalls()) == 0 && time.Now().Before(deadline) {
						time.Sleep(2 * time.Millisecond)
					}
				}
				return inner(ctx, cfg)
			}
			_ = agent.Serve(ctx, deps)
			calls := exec.manifestCalls()
			if tc.pending == nil {
				if len(calls) != 0 {
					t.Fatalf("%d INSTALL_MANIFEST calls with nothing pending, want none", len(calls))
				}
				return
			}
			if len(calls) == 0 || !bytes.Equal(calls[0].b, tc.pending) {
				t.Fatalf("%d INSTALL_MANIFEST calls; want the pending bundle manifest sent after connect", len(calls))
			}
		})
	}
}
