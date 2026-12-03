package outbox_test

import (
	"testing"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	"github.com/nofal82/warden-agent/internal/agent/outbox"
)

// TestKindOfPeek: kindOf names the member with the R11 peek, not a second
// strict decode, and agrees with the decoded payload for every member.
func TestKindOfPeek(t *testing.T) {
	t.Parallel()
	for _, p := range []*agentapiv1.OutboxPayload{
		envResult(1), trustResult(2), statusReply(3), advisory(4), oversize(), recovery(5),
	} {
		b := encode(t, 7, p)
		if err := outbox.CheckFile(7, b); err != nil {
			t.Fatalf("CheckFile: %v", err)
		}
		if got, want := outbox.KindOf(b), outbox.PayloadKind(p); got != want || got == "unknown" {
			t.Errorf("KindOf = %q, want %q", got, want)
		}
	}
	for _, b := range [][]byte{nil, {0x08, 0x07}, {0x08, 0x07, 0x12, 0x05}, {0x08, 0x07, 0x12, 0x02, 0x08, 0x01}} {
		if got := outbox.KindOf(b); got != "unknown" {
			t.Errorf("KindOf(%x) = %q, want unknown", b, got)
		}
	}
}

// TestCheckFileSeqPeek: agent-api R32a, message_seq is read with the
// scanner first; a file whose field 1 differs from its name, or is
// unreadable, fails.
func TestCheckFileSeqPeek(t *testing.T) {
	t.Parallel()
	b := encode(t, 7, envResult(1))
	if err := outbox.CheckFile(8, b); err == nil {
		t.Fatal("CheckFile accepted a message_seq that differs from the file name")
	}
	dup := append([]byte{0x08, 0x07}, b...)
	if err := outbox.CheckFile(7, dup); err == nil {
		t.Fatal("CheckFile accepted a duplicated message_seq")
	}
}
