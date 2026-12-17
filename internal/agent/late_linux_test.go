package agent_test

// Attack and failure tests for agent-api R28a (issue #110) on the agent
// side: the stop drain (Relay.Flush, ExecutorLink.Drain called by Serve
// after the stream has ended, on every return path), the dispatcher's
// handling of a late INSTALL_MANIFEST (never re-sent once the executor
// may have answered, while a newer pending manifest still goes), and no
// new delivery after stop. Written before the implementation; they fail
// to compile until Relay.Flush, ExecutorLink.Drain, agent.ErrStopped and
// ipc.ErrLate exist.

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

// R24, R28a: an INSTALL_MANIFEST whose reply is late may have been
// installed and answered (the late reply is queued by the relay), so the
// pending manifest is cleared and never sent again.
func TestDispatchManifestLateNotResent(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{reply: func(string, int) (ipc.Reply, error) {
		return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrLate)
	}}
	fx := newDispatch(t, exec, true)
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, []byte("FAKE-MANIFEST-LATE")))
	waitCalls(t, "INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) >= 1 })
	time.Sleep(ipc.RetryFirst + 500*time.Millisecond) // past the first backoff step
	if n := len(exec.manifestCalls()); n != 1 {
		t.Fatalf("INSTALL_MANIFEST sent %d times after a late reply, want exactly 1", n)
	}
}

// R24, R28a: a newer manifest accepted while the late one was in flight
// stays pending and is sent; the late one is not sent again.
func TestDispatchManifestLateNewerStaysPending(t *testing.T) {
	t.Parallel()
	hold := make(chan struct{})
	exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
		if n == 0 {
			<-hold
			return ipc.Reply{}, fmt.Errorf("fake: %w", ipc.ErrLate)
		}
		return signedReplyFor("manifest"), nil
	}}
	fx := newDispatch(t, exec, true)
	a, b := []byte("FAKE-MANIFEST-OLD"), []byte("FAKE-MANIFEST-NEW")
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, a))
	waitCalls(t, "first INSTALL_MANIFEST", 2*time.Second, func() bool { return len(exec.manifestCalls()) == 1 })
	mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, b))
	close(hold)
	waitCalls(t, "newer INSTALL_MANIFEST", ipc.RetryFirst+2*time.Second, func() bool { return len(exec.manifestCalls()) >= 2 })
	time.Sleep(ipc.RetryFirst + 200*time.Millisecond)
	calls := exec.manifestCalls()
	if len(calls) != 2 || !bytes.Equal(calls[0].b, a) || !bytes.Equal(calls[1].b, b) {
		t.Fatalf("INSTALL_MANIFEST sent %d times; want the old one once, then the newer one once", len(calls))
	}
}

// R24 (unchanged by R28a): a BUSY refusal and a failed connection are not
// answers; the pending manifest is sent again with backoff.
func TestDispatchManifestNotLateRetried(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		first func() (ipc.Reply, error)
	}{
		{"BUSY refusal", func() (ipc.Reply, error) { return refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY), nil }},
		{"failed connection", func() (ipc.Reply, error) {
			return ipc.Reply{}, fmt.Errorf("fake connect: %w", ipc.ErrUnavailable)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			exec := &fakeExec{reply: func(_ string, n int) (ipc.Reply, error) {
				if n == 0 {
					return tc.first()
				}
				return signedReplyFor("manifest"), nil
			}}
			fx := newDispatch(t, exec, true)
			doc := []byte("FAKE-MANIFEST-RETRY")
			mustAccept(t, fx.d, trustDelivery(wardenv1.TrustKind_TRUST_KIND_MANIFEST, doc))
			waitCalls(t, "re-sent INSTALL_MANIFEST", ipc.RetryFirst+2*time.Second, func() bool { return len(exec.manifestCalls()) >= 2 })
			if c := exec.manifestCalls(); !bytes.Equal(c[1].b, doc) {
				t.Fatal("re-sent bytes differ")
			}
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
			time.Sleep(50 * time.Millisecond)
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
