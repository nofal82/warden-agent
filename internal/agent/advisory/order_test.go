package advisory_test

// Attack tests for the advisory decoders added by issue #63: DecodeOrder
// (agent-api R31), SignedBody (R28), Verdict.Stop (executor-ipc R47), and
// the status checks of executor-ipc §4.7 fields 19 and 21 (R52a, AC37).
// Written before the implementation; they fail against the stubs.

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent/advisory"
)

const (
	orderEnv   = agentapiv1.ReplyKind_REPLY_KIND_ENVELOPE_RESULT
	orderTrust = agentapiv1.ReplyKind_REPLY_KIND_TRUST_RESULT
)

func resultBody(t testing.TB, boot []byte, seq uint64) []byte {
	t.Helper()
	return marshal(t, &wardenv1.ExecutorResultBody{
		FormatVersion: 1, ServerId: serverA,
		Outcome:    wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_EXECUTED,
		ReceivedAt: 1, SignedAt: 2, ResultSequence: seq, BootId: boot,
	})
}

func trustBody(t testing.TB, boot []byte, seq uint64) []byte {
	t.Helper()
	return marshal(t, &wardenv1.TrustInstallResultBody{
		FormatVersion: 1, ServerId: serverA,
		Kind:       wardenv1.TrustKind_TRUST_KIND_MANIFEST,
		Result:     wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_INSTALLED,
		ReceivedAt: 1, SignedAt: 2, ResultSequence: seq, BootId: boot,
	})
}

// executor-ipc §4.7 field 19: root_key_fingerprint required, exactly 32.
func TestDecodeStatusRootKeyFingerprint(t *testing.T) {
	t.Parallel()
	for _, n := range []int{31, 32} {
		b := marshal(t, statusBody(func(s *wardenv1.ExecutorStatusBody) { s.RootKeyFingerprint = bytes.Repeat([]byte{0x19}, n) }))
		if _, ok := advisory.DecodeStatus(b); ok != (n == 32) {
			t.Errorf("root_key_fingerprint of %d bytes: ok = %v, want %v", n, ok, n == 32)
		}
	}
}

// executor-ipc R23 M2 slice (Go reviewer round 3, #100): feature_level is
// absent in M2 and "the agent's advisory decode treat[s] its absence as
// feature level unknown, not as an invalid reply". AC37: a status from a
// current (M2) executor passes the agent's advisory decode, or R31
// ordering and R38 recovery reports silently stop.
func TestDecodeStatusM2FeatureLevelAbsent(t *testing.T) {
	t.Parallel()
	b := marshal(t, statusBody(func(s *wardenv1.ExecutorStatusBody) { s.FeatureLevel = nil }))
	h, ok := advisory.DecodeStatus(b)
	if !ok || h.ResultSequence != 77 || !h.RecoveryPending {
		t.Fatalf("DecodeStatus(M2 status without feature_level) = %+v, %v; want accepted", h, ok)
	}
}

// R31: boot_id and result_sequence from both signed result bodies; any
// failure gives ok=false so the reply is queued in arrival order.
func TestDecodeOrder(t *testing.T) {
	t.Parallel()
	boot := bytes.Repeat([]byte{0x16}, 16)
	cases := []struct {
		name string
		kind agentapiv1.ReplyKind
		b    []byte
		ok   bool
		seq  uint64
	}{
		{"envelope result", orderEnv, resultBody(t, boot, 21), true, 21},
		{"garbage", orderEnv, []byte("FAKE-GARBAGE"), false, 0},
		{"boot_id 15 bytes", orderEnv, resultBody(t, boot[:15], 21), false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			in := append([]byte(nil), tc.b...)
			got, seq, ok := advisory.DecodeOrder(tc.kind, in)
			if ok != tc.ok || seq != tc.seq || (ok && !bytes.Equal(got, boot)) {
				t.Fatalf("DecodeOrder = %x, %d, %v; want ok=%v seq=%d", got, seq, ok, tc.ok, tc.seq)
			}
			if ok {
				in[0] ^= 0xff
				if !bytes.Equal(got, boot) {
					t.Fatal("boot_id aliases the input")
				}
			}
		})
	}
}

// R28: SignedBody reads the body of a strictly decoded SignedDocument.
func TestSignedBody(t *testing.T) {
	t.Parallel()
	body := []byte("FAKE-BODY")
	doc := marshal(t, &wardenv1.SignedDocument{KeyId: bytes.Repeat([]byte{1}, 32), Body: body, Signature: bytes.Repeat([]byte{2}, 64)})
	dupBody := append(append([]byte(nil), doc...), protowire.AppendBytes(protowire.AppendTag(nil, 2, protowire.BytesType), []byte("FAKE-OTHER"))...)
	if got, ok := advisory.SignedBody(doc); !ok || !bytes.Equal(got, body) {
		t.Fatalf("SignedBody(valid) = %q, %v", got, ok)
	}
	for name, b := range map[string][]byte{
		"duplicate body": dupBody,
	} {
		if got, ok := advisory.SignedBody(b); ok {
			t.Errorf("%s: SignedBody = %q, true; want refused", name, got)
		}
	}
}

// executor-ipc R47: Stop is expires_at + MAX_SKEW when the body decoded.
func TestVerdictStop(t *testing.T) {
	t.Parallel()
	v := advisory.CheckEnvelope(signed(t, marshal(t, body(nil))), serverA, at(expiresAt-100))
	if !v.Forward || !v.Stop.Equal(time.Unix(expiresAt+maxSkewSeconds, 0)) {
		t.Fatalf("verdict %+v, want Forward and Stop = expires_at + %d s", v, maxSkewSeconds)
	}
	if v := advisory.CheckEnvelope([]byte{0x0a, 0x05, 0x01}, serverA, at(expiresAt)); !v.Stop.IsZero() {
		t.Fatalf("undecodable envelope: Stop = %v, want zero", v.Stop)
	}
}

// FuzzDecodeOrder: AC47, R31. Never panics, never modifies its input; ok
// implies a 16-byte boot_id.
func FuzzDecodeOrder(f *testing.F) {
	boot := bytes.Repeat([]byte{0x16}, 16)
	f.Add(uint8(0), resultBody(f, boot, 21))
	f.Add(uint8(1), trustBody(f, boot, 13))
	f.Add(uint8(0), trustBody(f, boot, 13))
	f.Add(uint8(1), resultBody(f, boot[:15], 1))
	f.Add(uint8(2), marshal(f, statusBody(nil)))
	f.Add(uint8(0), []byte{})
	kinds := []agentapiv1.ReplyKind{orderEnv, orderTrust, agentapiv1.ReplyKind_REPLY_KIND_STATUS, 0}
	f.Fuzz(func(t *testing.T, k uint8, b []byte) {
		orig := append([]byte(nil), b...)
		got, seq, ok := advisory.DecodeOrder(kinds[int(k)%len(kinds)], b)
		if !bytes.Equal(b, orig) {
			t.Fatal("DecodeOrder modified its input")
		}
		if ok && len(got) != 16 {
			t.Fatalf("ok with boot_id %x (sequence %d)", got, seq)
		}
	})
}
