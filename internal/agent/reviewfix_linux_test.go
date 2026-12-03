package agent_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// R33 item 2 (security review HIGH): no new envelope is acknowledged
// while the outbox is full, and none is forwarded.
func TestDispatchEnvelopeRefusedWhileOutboxFull(t *testing.T) {
	t.Parallel()
	exec := &fakeExec{}
	fx := newDispatch(t, exec, true)
	fx.setFull(true)
	if err := fx.d.Accept(envDelivery(envelope(t, 0, nil))); !errors.Is(err, agent.ErrQueueFull) {
		t.Fatalf("Accept while full = %v, want ErrQueueFull (not acknowledged)", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := len(exec.envelopeCalls()); n != 0 {
		t.Fatalf("%d EXECUTE requests while the outbox is full", n)
	}
}

// R31 (security review LOW): a reply released by its own rule never
// overtakes a lower held one of the same boot.
func TestRelayReleasesAscending(t *testing.T) {
	t.Parallel()
	s, boot := newSink(), bootID(0xa7)
	r := newRelay(t, 2*time.Second, s, nil)
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 1), nil)
	s.waitLen(t, 1, 500*time.Millisecond)
	first := r.OnSent(ipc.TypeExecute) // outstanding, holds both below
	d3 := r.OnSent(ipc.TypeStatus)
	d4 := r.OnSent(ipc.TypeStatus)
	d4(signedStatus(t, boot, 4), nil)
	d3(signedStatus(t, boot, 3), nil)
	first(ipc.Reply{}, ipc.ErrUnavailable) // nothing earlier is outstanding now
	got := statusSeqs(t, s.waitLen(t, 3, time.Second))
	if fmt.Sprint(got) != "[1 3 4]" {
		t.Fatalf("queued %v, want [1 3 4]", got)
	}
}

// Security review LOW: replies kept before the outbox opens are bounded;
// the oldest gives way and is counted.
func TestRelayEarlyRepliesBounded(t *testing.T) {
	t.Parallel()
	r := agent.NewRelay(agent.RelayConfig{Scan: noMatch, Hold: time.Millisecond})
	boot := bootID(0xa8)
	for i := range agent.MaxEarlyReplies + 3 {
		r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, uint64(i)+1), nil) // #nosec G115 -- small
	}
	var got []*agentapiv1.OutboxPayload
	r.SetEnqueue(func(p *agentapiv1.OutboxPayload) (uint64, error) { got = append(got, p); return 1, nil })
	if len(got) != agent.MaxEarlyReplies || r.Counts().NotQueued != 3 {
		t.Fatalf("%d queued, %d counted not queued; want %d and 3", len(got), r.Counts().NotQueued, agent.MaxEarlyReplies)
	}
}

// Redaction R18 and R41: withheld bodies are counted by reason.
func TestRelayCountsWithheld(t *testing.T) {
	t.Parallel()
	match := func(context.Context, string) (bool, error) { return true, nil }
	r := agent.NewRelay(agent.RelayConfig{Scan: match, Hold: time.Millisecond,
		Enqueue: func(*agentapiv1.OutboxPayload) (uint64, error) { return 1, nil }})
	r.OnSent(ipc.TypeStatus)(ipc.Reply{Type: 0x81, UnsignedBody: statusBytes(t, bootID(1), 1, nil)}, nil)
	if c := r.Counts(); c.Withheld != 1 {
		t.Fatalf("counts %+v, want one WITHHELD", c)
	}
}

// Redaction R18: the scan of every string field is exactly the list R18
// gives; a new string field in either body fails here, so the spec and
// the scan are reviewed together.
func TestR18StringFieldsAreTheListed(t *testing.T) {
	t.Parallel()
	var got []string
	var walk func(md protoreflect.MessageDescriptor, path string)
	walk = func(md protoreflect.MessageDescriptor, path string) {
		for i := range md.Fields().Len() {
			f := md.Fields().Get(i)
			p := path + "." + string(f.Name())
			switch f.Kind() {
			case protoreflect.StringKind:
				got = append(got, p)
			case protoreflect.MessageKind:
				if f.Message().FullName() != md.FullName() {
					walk(f.Message(), p)
				}
			}
		}
	}
	walk((&wardenv1.ExecutorStatusBody{}).ProtoReflect().Descriptor(), "status")
	walk((&wardenv1.TrustInstallResultBody{}).ProtoReflect().Descriptor(), "trust")
	want := []string{"status.server_id", "status.binary_version", "status.installed_release_version",
		"status.frozen.playbook_id", "status.db_instances.unit_id", "trust.server_id"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("string fields %v, R18 lists %v", got, want)
	}
}

// Security review LOW: a symbolic link at the recovery record is refused,
// never followed.
func TestRecoveryLogRefusesSymlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, make([]byte, agent.RecoveryIDBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, agent.RecoveryFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.OpenRecoveryLog(dir); err == nil {
		t.Fatal("OpenRecoveryLog followed a symbolic link")
	}
}
