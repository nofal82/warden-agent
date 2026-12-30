package agent_test

// Attack and failure tests for agent-api R28a (issue #110) on the agent
// side: the stop drain (Relay.Flush, ExecutorLink.Drain called by Serve
// after the stream has ended, on every return path), the dispatcher's
// handling of a late INSTALL_MANIFEST (re-sent with backoff until an
// answer, since Go reviewer round 7 item 40, issue #133; a newer pending
// manifest replaces it), and no new delivery after stop.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/agent/controlplane"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// --- Relay.Flush: the stop drain -------------------------------------------

// R28a item 2: Flush queues every held reply at once, ignoring the hold
// and the outstanding request before them, per boot in ascending
// result_sequence, boots in ascending boot_id order.
func TestRelayFlushReleasesHeld(t *testing.T) {
	t.Parallel()
	bootA, bootB := bootID(0xa1), bootID(0xb2)
	for _, tc := range []struct {
		name string
		run  func(r *agent.Relay)
		want string
	}{
		{"one boot, out of order", func(r *agent.Relay) {
			r.OnSent(ipc.TypeStatus)(signedStatus(t, bootA, 4), nil) // first: queued
			_ = r.OnSent(ipc.TypeStatus)                             // 5: outstanding, never answered
			d6, d7 := r.OnSent(ipc.TypeStatus), r.OnSent(ipc.TypeStatus)
			d7(signedStatus(t, bootA, 7), nil)
			d6(signedStatus(t, bootA, 6), nil)
		}, "[4 6 7]"},
		{"two boots", func(r *agent.Relay) {
			_ = r.OnSent(ipc.TypeStatus) // outstanding, never answered
			dB, dA9, dA8 := r.OnSent(ipc.TypeStatus), r.OnSent(ipc.TypeStatus), r.OnSent(ipc.TypeStatus)
			dB(signedStatus(t, bootB, 3), nil)
			dA9(signedStatus(t, bootA, 9), nil)
			dA8(signedStatus(t, bootA, 8), nil)
		}, "[8 9 3]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := newSink()
			r := newRelay(t, time.Hour, s, nil)
			tc.run(r)
			before := s.len()
			r.Flush()
			got := statusSeqs(t, s.all())
			if fmt.Sprint(got) != tc.want {
				t.Fatalf("after Flush queued %v (%d before), want %s at once", got, before, tc.want)
			}
		})
	}
}

// R28a: Flush does not close the relay. A late reply that arrives after
// it (an outstanding request answered during the drain) is still queued.
func TestRelayLateReplyAfterFlushQueued(t *testing.T) {
	t.Parallel()
	s, boot := newSink(), bootID(0xa1)
	r := newRelay(t, time.Hour, s, nil)
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 4), nil)
	late := r.OnSent(ipc.TypeExecute)
	r.Flush()
	late(ipc.Reply{Type: 0x82, Signed: container(t, resultBytes(t, boot, 5))}, nil)
	ps := s.waitLen(t, 2, time.Second)
	if ps[1].GetSignedReply().GetKind() != kindEnv {
		t.Fatalf("second payload %v, want the late envelope result", ps[1])
	}
}

// --- Dispatcher --------------------------------------------------------------

// R24 as amended by Go reviewer round 7 item 40 (issue #133): a manifest
// handoff that timed out (ErrLate) is not a refusal. The same bytes are
// sent again with the R47 backoff (1 s doubling to 30 s) until an answer
// comes back; the answer clears the pending slot and ends the re-sends.
// The backoff is the test's: no real second passes.
func TestDispatchManifestLateResent(t *testing.T) {
	t.Parallel()
	const lates = 7
	exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
		if n < lates {
			return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrLate)
		}
		return signedReplyFor("manifest"), nil
	}}
	bo := &backoff{}
	fx := startDispatch(t, exec, bo, nil)
	doc := []byte("FAKE-MANIFEST-LATE")
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, doc))
	waitCalls(t, "the answered INSTALL_MANIFEST", 5*time.Second, func() bool {
		return len(exec.manifestCalls()) >= lates+1 && fx.d.PendingManifest() == nil
	})
	calls := exec.manifestCalls()
	for i, c := range calls {
		if !bytes.Equal(c.b, doc) {
			t.Fatalf("INSTALL_MANIFEST %d carried other bytes; R24 re-sends the same manifest", i)
		}
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}
	if got := bo.all(); !slices.Equal(got, want) {
		t.Fatalf("backoff waits %v, want %v (R47: 1 s doubling to 30 s)", got, want)
	}
	requireIdleThenProbe(t, fx, exec, lates+1)
	if got := bo.all(); len(got) != lates {
		t.Fatalf("%d backoff waits after the answer, want none (an answer ends the re-sends)", len(got)-lates)
	}
}

// R24 (issue #133): a newer manifest accepted while one is in flight
// replaces it. When the in-flight one then times out, the newer one is
// sent and the old one never again, whether the old one came from the
// control plane or from the enrollment bundle (PendBundle).
func TestDispatchManifestLateNewerReplaces(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		bundle bool
	}{
		{"old from the control plane", false},
		{"old from the enrollment bundle", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hold := make(chan struct{})
			exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
				if n == 0 {
					<-hold
					return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrLate)
				}
				return signedReplyFor("manifest"), nil
			}}
			a, b := []byte("FAKE-MANIFEST-OLD"), []byte("FAKE-MANIFEST-NEW")
			fx := startDispatch(t, exec, &backoff{}, func(d *agent.Dispatcher) {
				if tc.bundle {
					d.PendBundle(a)
				}
			})
			if !tc.bundle {
				mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, a))
			}
			waitCalls(t, "first INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) == 1 })
			mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, b))
			close(hold)
			waitCalls(t, "newer INSTALL_MANIFEST answered", 2*time.Second, func() bool {
				return len(exec.manifestCalls()) >= 2 && fx.d.PendingManifest() == nil
			})
			calls := exec.manifestCalls()
			if !bytes.Equal(calls[0].b, a) || !bytes.Equal(calls[1].b, b) {
				t.Fatalf("INSTALL_MANIFEST order wrong; want the old one, then the newer one")
			}
			requireIdleThenProbe(t, fx, exec, 2)
		})
	}
}

// R24, R47 (issue #133): an IPC protocol refusal (BUSY, SHUTTING_DOWN,
// THROTTLED), a failed connection and a timeout are not answers; the same
// bytes are sent again after one backoff step, and the answer ends it.
func TestDispatchManifestNotLateRetried(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		first func() (ipc.Reply, error)
	}{
		{"BUSY refusal", func() (ipc.Reply, error) { return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY), nil }},
		{"SHUTTING_DOWN refusal", func() (ipc.Reply, error) {
			return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN), nil
		}},
		{"THROTTLED refusal", func() (ipc.Reply, error) {
			return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED), nil
		}},
		{"failed connection", func() (ipc.Reply, error) {
			return ipc.Reply{}, fmt.Errorf("fake connect: %w", ipc.ErrUnavailable)
		}},
		{"late reply", func() (ipc.Reply, error) { return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrLate) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
				if n == 0 {
					return tc.first()
				}
				return signedReplyFor("manifest"), nil
			}}
			bo := &backoff{}
			fx := startDispatch(t, exec, bo, nil)
			doc := []byte("FAKE-MANIFEST-RETRY")
			mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, doc))
			waitCalls(t, "re-sent INSTALL_MANIFEST answered", 2*time.Second, func() bool {
				return len(exec.manifestCalls()) >= 2 && fx.d.PendingManifest() == nil
			})
			if c := exec.manifestCalls(); !bytes.Equal(c[1].b, doc) {
				t.Fatal("re-sent bytes differ")
			}
			if got := bo.all(); !slices.Equal(got, []time.Duration{ipc.RetryFirst}) {
				t.Fatalf("backoff waits %v, want one of %v before the re-send", got, ipc.RetryFirst)
			}
			requireIdleThenProbe(t, fx, exec, 2)
		})
	}
}

// R28a item 2: after stop no new delivery is accepted: Accept returns
// ErrStopped (so it is not acknowledged) and queues and reports nothing.
func TestDispatchAcceptAfterStop(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		c    func(t *testing.T) *agentapiv1.DeliveryContent
	}{
		{"envelope", func(t *testing.T) *agentapiv1.DeliveryContent { return envDelivery(envelope(t, 1, nil)) }},
		{"manifest", func(*testing.T) *agentapiv1.DeliveryContent {
			return trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, []byte("FAKE-MANIFEST-STOP"))
		}},
		{"oversize manifest", func(*testing.T) *agentapiv1.DeliveryContent {
			return trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, bytes.Repeat([]byte{0x4d}, fwdMaxTrust+1))
		}},
		{"status request", func(*testing.T) *agentapiv1.DeliveryContent { return statusReq(challenge(0xc5)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{}
			fx := newDispatch(t, exec, false)
			ctx, cancel := context.WithCancel(context.Background())
			ran := make(chan struct{})
			go func() { fx.d.Run(ctx); close(ran) }()
			cancel()
			select {
			case <-ran:
			case <-time.After(2 * time.Second):
				t.Fatal("Run did not return after its ctx ended")
			}
			if err := fx.d.Accept(tc.c(t)); !errors.Is(err, agent.ErrStopped) {
				t.Fatalf("Accept after stop = %v, want ErrStopped", err)
			}
			// No settle sleep: Run has returned, so nothing runs after
			// Accept, and Accept itself is synchronous.
			if n, st, out := len(exec.snapshot()), len(fx.st.all()), fx.out.len(); n+st+out != 0 {
				t.Fatalf("after stop: %d executor requests, %d status requests, %d outbox payloads; want none", n, st, out)
			}
		})
	}
}

// --- Serve: Drain ------------------------------------------------------------

// serveWithDrain prepares Serve with an executor link whose Drain records
// itself, and a Connect that records when it has returned.
func serveWithDrain(t *testing.T, cancel context.CancelFunc) (*fixture, agent.Deps, *serveFakes, *atomic.Int32) {
	t.Helper()
	f, deps := newFixture(t, withToken())
	deps.Enroll = func(context.Context, *identity.StateDir, identity.EnrollInput, identity.EnrollFunc) (identity.Identity, error) {
		f.rec.add("Enroll")
		return enrolledIdentity(t), nil
	}
	s := withServe(f, &deps, cancel, 1)
	inner := deps.Connect
	deps.Connect = func(ctx context.Context, cfg controlplane.StreamConfig) error {
		err := inner(ctx, cfg)
		f.rec.add("ConnectReturned")
		return err
	}
	var drains atomic.Int32
	deps.Executor = func(context.Context, []byte, func() bool, *slog.Logger) agent.ExecutorLink {
		return agent.ExecutorLink{Available: func() bool { return true }, Drain: func() {
			drains.Add(1)
			f.rec.add("Drain")
		}}
	}
	return f, deps, s, &drains
}

// R28a item 2: Serve calls Drain exactly once before it returns, on the
// stop path and on every error path after the executor link exists, and
// only after the stream has returned (no delivery is accepted during the
// drain, and every reply reaches the outbox before exit).
func TestServeDrainOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		mut     func(f *fixture, deps *agent.Deps)
		connect bool
	}{
		{"stop signal", func(*fixture, *agent.Deps) {}, true},
		{"stream error", func(f *fixture, deps *agent.Deps) {
			deps.Connect = func(context.Context, controlplane.StreamConfig) error {
				f.rec.add("Connect")
				f.rec.add("ConnectReturned")
				return errors.New("fake stream failure")
			}
		}, true},
		{"contract rules error", func(_ *fixture, deps *agent.Deps) {
			deps.CheckRules = func() error { return errors.New("fake rules failure") }
		}, false},
		{"instance ID error", func(_ *fixture, deps *agent.Deps) {
			deps.InstanceID = func() (string, error) { return "", errors.New("fake instance failure") }
		}, false},
		{"outbox error", func(_ *fixture, deps *agent.Deps) {
			deps.OpenOutbox = func() (controlplane.Outbox, error) { return nil, errors.New("fake outbox failure") }
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f, deps, _, drains := serveWithDrain(t, cancel)
			tc.mut(f, &deps)
			_ = agent.Serve(ctx, deps)
			if n := drains.Load(); n != 1 {
				t.Fatalf("Drain called %d times before Serve returned, want exactly 1 (calls %v)", n, f.rec.got())
			}
			calls := f.rec.got()
			if !tc.connect {
				return
			}
			if r, d := slices.Index(calls, "ConnectReturned"), slices.Index(calls, "Drain"); r < 0 || d < r {
				t.Fatalf("calls = %v, want Drain after the stream returned", calls)
			}
		})
	}
}

// drainOutbox is an outbox the relay can write to (Enqueue).
type drainOutbox struct {
	nopOutbox
	s *sink
}

func (o drainOutbox) Enqueue(p *agentapiv1.OutboxPayload) (uint64, error) { return o.s.enqueue(p) }

// R28a item 2, AC22a: no reply is lost at stop. A reply still held when
// the stream ends is in the outbox when Serve returns, because Drain
// (Relay.Flush here) ran first.
func TestServeDrainNoReplyLost(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f, deps, _, _ := serveWithDrain(t, cancel)
	s, boot := newSink(), bootID(0xa1)
	r := newRelay(t, time.Hour, nil, nil)
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 4), nil) // before the outbox: kept, queued at connect
	_ = r.OnSent(ipc.TypeStatus)                            // outstanding through the stop
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 6), nil) // held behind it for an hour
	deps.OpenOutbox = func() (controlplane.Outbox, error) { f.rec.add("OpenOutbox"); return drainOutbox{s: s}, nil }
	deps.Executor = func(context.Context, []byte, func() bool, *slog.Logger) agent.ExecutorLink {
		return agent.ExecutorLink{
			Available: func() bool { return true }, Client: &fakeExec{}, Status: &fakeStatus{}, Relay: r,
			Drain: func() { f.rec.add("Drain"); r.Flush() },
		}
	}
	var atStreamEnd int
	inner := deps.Connect
	deps.Connect = func(ctx context.Context, cfg controlplane.StreamConfig) error {
		err := inner(ctx, cfg)
		atStreamEnd = s.len()
		return err
	}
	if err := agent.Serve(ctx, deps); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve = %v", err)
	}
	if atStreamEnd != 1 {
		t.Fatalf("%d payloads queued when the stream ended, want 1 (sequence 6 still held)", atStreamEnd)
	}
	if got := statusSeqs(t, s.all()); fmt.Sprint(got) != "[4 6]" {
		t.Fatalf("outbox at Serve return = %v, want [4 6]: the held reply was lost", got)
	}
}
