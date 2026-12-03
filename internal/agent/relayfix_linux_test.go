package agent_test

// Fixtures shared by the issue #63 tests (reply forwarding, ordering,
// recovery reports and delivery dispatch). Keys and key-like bytes are
// built at runtime from repeated seeds; nothing here is a secret.

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

const (
	fwdServerA  = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
	fwdServerB  = "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d"
	fwdExpires  = int64(1_800_000_000)
	fwdMaxSkew  = 60
	fwdMaxEnv   = 16_384 // SignedEnvelope max_message_bytes
	fwdMaxTrust = 32_768 // MAX_MANIFEST_BYTES (executor-ipc §4.2)
)

func fwdMarshal(t testing.TB, m proto.Message) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func bootID(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

// container wraps body as a SignedDocument with a fake key ID and
// signature (the agent never verifies them).
func container(t testing.TB, body []byte) []byte {
	t.Helper()
	return fwdMarshal(t, &wardenv1.SignedDocument{
		KeyId:     bytes.Repeat([]byte{0x4b}, 32),
		Body:      body,
		Signature: bytes.Repeat([]byte{0x53}, 64),
	})
}

func statusMsg(boot []byte, seq uint64, mut func(*wardenv1.ExecutorStatusBody)) *wardenv1.ExecutorStatusBody {
	s := &wardenv1.ExecutorStatusBody{
		FormatVersion:      1,
		ServerId:           fwdServerA,
		TrustState:         wardenv1.TrustState_TRUST_STATE_AVAILABLE,
		RootKeyFingerprint: bytes.Repeat([]byte{0x19}, 32),
		FeatureLevel: &wardenv1.FeatureLevel{
			CgroupVersion:   wardenv1.CgroupVersion_CGROUP_VERSION_V2,
			HelperLaunch:    wardenv1.HelperLaunchMethod_HELPER_LAUNCH_METHOD_CLONE_INTO_CGROUP,
			HelperCleanup:   wardenv1.HelperCleanupMethod_HELPER_CLEANUP_METHOD_CGROUP_KILL,
			ProcessIdentity: wardenv1.ProcessIdentityMethod_PROCESS_IDENTITY_METHOD_PIDFD,
		},
		ResultSequence:         seq,
		BootId:                 boot,
		HighestEnvelopeCounter: 1 << 40,
	}
	if mut != nil {
		mut(s)
	}
	return s
}

func statusBytes(t testing.TB, boot []byte, seq uint64, mut func(*wardenv1.ExecutorStatusBody)) []byte {
	t.Helper()
	return fwdMarshal(t, statusMsg(boot, seq, mut))
}

func resultBytes(t testing.TB, boot []byte, seq uint64) []byte {
	t.Helper()
	return fwdMarshal(t, &wardenv1.ExecutorResultBody{
		FormatVersion:  1,
		ServerId:       fwdServerA,
		Outcome:        wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_EXECUTED,
		ReceivedAt:     1,
		SignedAt:       2,
		ResultSequence: seq,
		BootId:         boot,
	})
}

func trustBytes(t testing.TB, boot []byte, seq uint64) []byte {
	t.Helper()
	return fwdMarshal(t, &wardenv1.TrustInstallResultBody{
		FormatVersion:  1,
		ServerId:       fwdServerA,
		Kind:           wardenv1.TrustKind_TRUST_KIND_MANIFEST,
		Result:         wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_INSTALLED,
		ReceivedAt:     1,
		SignedAt:       2,
		ResultSequence: seq,
		BootId:         boot,
	})
}

// signedStatus is a checked STATUS reply carrying a signed status body.
func signedStatus(t testing.TB, boot []byte, seq uint64) ipc.Reply {
	t.Helper()
	return ipc.Reply{Type: byte(ipc.TypeStatus) | 0x80, Signed: container(t, statusBytes(t, boot, seq, nil))}
}

func refusal(code wardenv1.IpcRefusalCode) ipc.Reply {
	return ipc.Reply{Type: ipc.ReplyRefusal, Refusal: code}
}

func noMatch(context.Context, string) (bool, error) { return false, nil }

func identityRedact(_ context.Context, r *wardenv1.PrimitiveResult) (*wardenv1.PrimitiveResult, error) {
	return r, nil
}

// --- envelopes -------------------------------------------------------------

func envBody(mut func(*wardenv1.EnvelopeBody)) *wardenv1.EnvelopeBody {
	b := &wardenv1.EnvelopeBody{
		FormatVersion:   1,
		ActionId:        "01890a5d-ac96-774b-bcce-b302099a8057",
		TargetServerId:  fwdServerA,
		PlaybookId:      "service-recover",
		PlaybookVersion: "1.2.3",
		PlaybookDigest:  bytes.Repeat([]byte{0xab}, 32),
		StepId:          "restart",
		Params: &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceRestart{
			ServiceRestart: &wardenv1.ServiceRestartRequest{Unit: "nginx.service"},
		}},
		PolicyDecision: &wardenv1.PolicyDecision{
			DecisionId:         "6a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d",
			AutonomyLevel:      wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2,
			PolicyBundleDigest: bytes.Repeat([]byte{0xcd}, 32),
		},
		CreatedAt:       fwdExpires - 300,
		ExpiresAt:       fwdExpires,
		IdempotencyKey:  "FAKE-IDEM-123",
		EnvelopeCounter: 42, // R52a, AC37
	}
	if mut != nil {
		mut(b)
	}
	return b
}

// envelope returns SignedEnvelope bytes; n makes distinct envelopes.
func envelope(t testing.TB, n int, mut func(*wardenv1.EnvelopeBody)) []byte {
	t.Helper()
	b := envBody(mut)
	b.EnvelopeCounter = uint64(42 + n) // #nosec G115 -- small test counter
	return fwdMarshal(t, &wardenv1.SignedEnvelope{
		KeyId:     bytes.Repeat([]byte{1}, 32),
		Body:      fwdMarshal(t, b),
		Signature: bytes.Repeat([]byte{2}, 64),
	})
}

func envDelivery(b []byte) *agentapiv1.DeliveryContent {
	return &agentapiv1.DeliveryContent{Content: &agentapiv1.DeliveryContent_Envelope{
		Envelope: &agentapiv1.EnvelopeDelivery{SignedEnvelope: b}}}
}

func trustDelivery(k wardenv1.TrustKind, doc []byte) *agentapiv1.DeliveryContent {
	return &agentapiv1.DeliveryContent{Content: &agentapiv1.DeliveryContent_TrustDocument{
		TrustDocument: &agentapiv1.TrustDocument{Kind: k, Document: doc}}}
}

func statusReq(ch []byte) *agentapiv1.DeliveryContent {
	return &agentapiv1.DeliveryContent{Content: &agentapiv1.DeliveryContent_StatusRequest{
		StatusRequest: &agentapiv1.StatusRequest{Challenge: ch}}}
}

func challenge(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// --- outbox recorder -------------------------------------------------------

// sink records every payload the code under test enqueues.
type sink struct {
	mu   sync.Mutex
	got  []*agentapiv1.OutboxPayload
	seq  uint64
	tick chan struct{}
}

func newSink() *sink { return &sink{tick: make(chan struct{}, 1024)} }

func (s *sink) enqueue(p *agentapiv1.OutboxPayload) (uint64, error) {
	s.mu.Lock()
	s.got = append(s.got, proto.Clone(p).(*agentapiv1.OutboxPayload))
	s.seq++
	n := s.seq
	s.mu.Unlock()
	s.tick <- struct{}{}
	return n, nil
}

func (s *sink) all() []*agentapiv1.OutboxPayload {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*agentapiv1.OutboxPayload(nil), s.got...)
}

func (s *sink) len() int { return len(s.all()) }

// waitLen waits up to d for at least n payloads.
func (s *sink) waitLen(t *testing.T, n int, d time.Duration) []*agentapiv1.OutboxPayload {
	t.Helper()
	deadline := time.Now().Add(d)
	for s.len() < n {
		if time.Now().After(deadline) {
			t.Fatalf("enqueued %d payloads within %v, want %d", s.len(), d, n)
		}
		time.Sleep(2 * time.Millisecond)
	}
	return s.all()
}

// statusSeqs reads result_sequence of every signed status report, in
// enqueue order, with the test's own (non-advisory) decode.
func statusSeqs(t *testing.T, ps []*agentapiv1.OutboxPayload) []uint64 {
	t.Helper()
	var out []uint64
	for _, p := range ps {
		r := p.GetSignedReply()
		if r == nil {
			continue
		}
		var d wardenv1.SignedDocument
		var s wardenv1.ExecutorStatusBody
		if proto.Unmarshal(r.GetSigned(), &d) != nil || proto.Unmarshal(d.GetBody(), &s) != nil {
			out = append(out, 0)
			continue
		}
		out = append(out, s.GetResultSequence())
	}
	return out
}

func runCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}
