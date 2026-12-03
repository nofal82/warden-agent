//go:build linux

package ipc_test

// agent-api AC37 and R52a, agent half (issue #63): an envelope carrying
// envelope_counter reaches the executor byte-identical through the
// Dispatcher and the IPC client; a status carrying boot_id and
// highest_envelope_counter passes the agent's advisory decode and reaches
// the outbox payload byte-identical through the client's OnSent hook and
// the Relay. Written before the implementation.

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/agent/advisory"
	"github.com/nofal82/warden-agent/internal/ipc"
)

const ac37Server = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"

type noStatus struct{}

func (noStatus) Request(context.Context, []byte) bool { return false }

type payloads struct {
	mu  sync.Mutex
	got []*agentapiv1.OutboxPayload
}

func (p *payloads) enqueue(m *agentapiv1.OutboxPayload) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, m)
	return uint64(len(p.got)), nil
}

func (p *payloads) all() []*agentapiv1.OutboxPayload {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]*agentapiv1.OutboxPayload(nil), p.got...)
}

func ac37Envelope(t *testing.T, now time.Time) []byte {
	t.Helper()
	exp := now.Add(5 * time.Minute).Unix()
	body := marshal(t, &wardenv1.EnvelopeBody{
		FormatVersion: 1, ActionId: "01890a5d-ac96-774b-bcce-b302099a8057", TargetServerId: ac37Server,
		PlaybookId: "service-recover", PlaybookVersion: "1.2.3", PlaybookDigest: bytes.Repeat([]byte{0xab}, 32), StepId: "restart",
		Params: &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceRestart{
			ServiceRestart: &wardenv1.ServiceRestartRequest{Unit: "nginx.service"}}},
		PolicyDecision: &wardenv1.PolicyDecision{DecisionId: "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d",
			AutonomyLevel: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2, PolicyBundleDigest: bytes.Repeat([]byte{0xcd}, 32)},
		CreatedAt: exp - 300, ExpiresAt: exp, IdempotencyKey: "FAKE-IDEM-123",
		EnvelopeCounter: 1<<40 + 7, // field 13
	})
	return marshal(t, &wardenv1.SignedEnvelope{KeyId: bytes.Repeat([]byte{1}, 32), Body: body, Signature: bytes.Repeat([]byte{2}, 64)})
}

// AC37, R22, R52a: Dispatcher → ipc client → executor, bytes unchanged.
func TestAC37EnvelopeCounterReachesExecutor(t *testing.T) {
	t.Parallel()
	f := newFake(t, write(validExecuteFrame(t)))
	c := client(t, f.dir)
	now := time.Now()
	env := ac37Envelope(t, now)
	out := &payloads{}
	d := agent.NewDispatcher(agent.DispatchConfig{
		Executor: c, Status: noStatus{}, ServerID: ac37Server, Enqueue: out.enqueue,
		OutboxFull: func() bool { return false }, Now: func() time.Time { return now },
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go d.Run(ctx)
	if err := d.Accept(&agentapiv1.DeliveryContent{Content: &agentapiv1.DeliveryContent_Envelope{
		Envelope: &agentapiv1.EnvelopeDelivery{SignedEnvelope: env}}}); err != nil {
		t.Fatalf("Accept: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for f.conns() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	recs := f.Records()
	if len(recs) == 0 {
		t.Fatalf("no EXECUTE reached the executor; outbox %v", out.all())
	}
	if !bytes.Equal(recs[0].header[:2], []byte{1, byte(ipc.TypeExecute)}) || !bytes.Equal(recs[0].payload, env) {
		t.Fatalf("EXECUTE header %x payload differs from the envelope with envelope_counter (AC37)", recs[0].header)
	}
}

// AC37, R28, R31, R52a: status with fields 31 and 32 → client OnSent →
// Relay → outbox, signed bytes unchanged, advisory decode accepted.
func TestAC37StatusCountersReachOutbox(t *testing.T) {
	t.Parallel()
	body := marshal(t, &wardenv1.ExecutorStatusBody{
		FormatVersion: 1, ServerId: ac37Server, TrustState: wardenv1.TrustState_TRUST_STATE_AVAILABLE,
		RootKeyFingerprint: bytes.Repeat([]byte{0x19}, 32),
		FeatureLevel: &wardenv1.FeatureLevel{
			CgroupVersion:   wardenv1.CgroupVersion_CGROUP_VERSION_V2,
			HelperLaunch:    wardenv1.HelperLaunchMethod_HELPER_LAUNCH_METHOD_CLONE_INTO_CGROUP,
			HelperCleanup:   wardenv1.HelperCleanupMethod_HELPER_CLEANUP_METHOD_CGROUP_KILL,
			ProcessIdentity: wardenv1.ProcessIdentityMethod_PROCESS_IDENTITY_METHOD_PIDFD,
		},
		ResultSequence: 3, BootId: bytes.Repeat([]byte{0x31}, 16), HighestEnvelopeCounter: 1<<40 + 7,
	})
	if _, ok := advisory.DecodeStatus(body); !ok {
		t.Fatal("DecodeStatus refused a status with boot_id and highest_envelope_counter (R52a)")
	}
	doc := signedDoc(testKeyID, "warden/v1/executor-status", body)
	want := marshal(t, doc)
	f := newFake(t, write(frame(0x81, marshal(t, &wardenv1.StatusReply{Signed: doc}))))
	out := &payloads{}
	r := agent.NewRelay(agent.RelayConfig{Enqueue: out.enqueue,
		Scan: func(context.Context, string) (bool, error) { return false, nil }})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go r.Run(ctx)
	c := ipc.NewForTest(t, ipc.Config{Dir: f.dir, OnSent: r.OnSent}, selfUID, selfUID)
	c.SetTimeouts(time.Second, time.Second, time.Second, time.Second)
	if _, err := c.Status(ctx, nil); err != nil {
		t.Fatalf("Status: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(out.all()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := out.all()
	if len(got) != 1 {
		t.Fatalf("%d outbox payloads, want the one status report", len(got))
	}
	sr := got[0].GetSignedReply()
	if sr.GetKind() != agentapiv1.ReplyKind_REPLY_KIND_STATUS || !bytes.Equal(sr.GetSigned(), want) {
		t.Fatalf("report kind %v; signed bytes equal = %v (AC37)", sr.GetKind(), bytes.Equal(sr.GetSigned(), want))
	}
	if b, ok := advisory.SignedBody(sr.GetSigned()); !ok || !bytes.Equal(b, body) {
		t.Fatal("outbox container does not carry the status body unchanged")
	}
}
