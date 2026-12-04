//go:build wardentest

package executor

// agent-api AC37 and R52a, executor half (issue #63): the status body the
// executor signs on the agent socket must pass the agent's advisory decode
// (strict decoder, declared enum values, required fields), or the agent
// cannot order replies (R31) or report recoveries (R38).
//
// depguard (executor-no-network) forbids the agent API package here, so
// agentapiv1.CheckDeclared cannot be called; checkContract below walks
// the same two contract options (warden.v1.required and declared enum
// values) over the decoded body. executor-ipc R23 (M2 slice, Go reviewer
// round 3, #100) makes field 21 feature_level absent in M2, so it is the
// one required field allowed to be missing.

import (
	"bytes"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/envelope/wirescan"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
)

// m2Absent are the required fields executor-ipc R23 lets M2 leave out.
var m2Absent = map[protoreflect.FullName]bool{"warden.v1.ExecutorStatusBody.feature_level": true}

func checkContract(m protoreflect.Message) error {
	fs := m.Descriptor().Fields()
	for i := range fs.Len() {
		fd := fs.Get(i)
		if req, _ := proto.GetExtension(fd.Options(), wardenv1.E_Required).(bool); req && !m.Has(fd) && !m2Absent[fd.FullName()] {
			return fmt.Errorf("%s is required", fd.FullName())
		}
	}
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		vals := []protoreflect.Value{v}
		if fd.IsList() {
			vals = vals[:0]
			for j := range v.List().Len() {
				vals = append(vals, v.List().Get(j))
			}
		}
		for _, x := range vals {
			switch fd.Kind() {
			case protoreflect.EnumKind:
				if fd.Enum().Values().ByNumber(x.Enum()) == nil {
					err = fmt.Errorf("%s: undeclared value %d", fd.FullName(), x.Enum())
				}
			case protoreflect.MessageKind:
				err = checkContract(x.Message())
			}
			if err != nil {
				return false
			}
		}
		return true
	})
	return err
}

func TestAC37StatusBodyPassesAgentDecode(t *testing.T) {
	fx := newTrustFix(t)
	s := fx.service()
	_, r := fx.statusOn(s, fx.st, ipcserver.PeerAgent, bytes.Repeat([]byte{0xc4}, 32))
	raw := fx.signedBody(fx.st, r.GetSigned(), r.GetUnsignedBody(), litStatus)
	var b wardenv1.ExecutorStatusBody
	if err := wirescan.Unmarshal(raw, &b); err != nil {
		t.Fatalf("status body fails the shared strict decoder: %v", err)
	}
	if err := checkContract(b.ProtoReflect()); err != nil {
		t.Fatalf("status body fails the declared-value check: %v", err)
	}
	switch {
	case len(b.GetRootKeyFingerprint()) != 32:
		t.Fatalf("root_key_fingerprint of %d bytes, want 32", len(b.GetRootKeyFingerprint()))
	case b.GetTrustState() == wardenv1.TrustState_TRUST_STATE_UNSPECIFIED:
		t.Fatal("trust_state unspecified")
	case len(b.GetBootId()) != 16 || b.GetResultSequence() < 1:
		t.Fatalf("boot_id %x result_sequence %d on the agent socket", b.GetBootId(), b.GetResultSequence())
	}
}
