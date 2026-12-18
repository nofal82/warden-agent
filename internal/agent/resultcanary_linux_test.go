package agent_test

// Go reviewer round 6, item 13, the end-to-end half ("an end-to-end canary
// that never reaches the outbox"). Read per agent-api R35 (Nofal,
// 2026-12-18): the redacted typed result does enter the outbox, but no
// free text a server controls can travel in it. A canary is planted in
// every value systemctl controls (Names, ConsistsOf, BoundBy,
// UnitFileState, Type, SubState, Result and the restart's output); the
// real P11 primitive runs over that fake systemctl, its result goes
// through the real relay and redaction pipeline, and no outbox byte holds
// the canary, while the typed result itself is still forwarded.

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/executor/primitives"
	"github.com/nofal82/warden-agent/internal/ipc"
	agentredact "github.com/nofal82/warden-agent/internal/redact"
)

// canarySystemctl answers show with the canary in every free-form value
// and restart with the canary as its output.
type canarySystemctl struct{ canary string }

func (s canarySystemctl) Run(_ context.Context, args ...string) (primitives.Output, error) {
	if args[0] == "restart" {
		return primitives.Output{Stdout: []byte("restarted " + s.canary + "\n")}, nil
	}
	lc := strings.ToLower(s.canary)
	show := strings.Join([]string{
		"Id=nginx.service",
		"Names=nginx.service " + s.canary + ".service",
		"LoadState=loaded",
		"UnitFileState=" + lc,
		"ActiveState=active",
		"Type=" + lc,
		"ConsistsOf=" + s.canary + ".service",
		"BoundBy=" + s.canary + ".target",
		"SubState=" + lc,
		"Result=" + lc,
		"NRestarts=0", "ExecMainStatus=0", "ExecMainPID=42",
		"ActiveEnterTimestampMonotonic=7", "CanReload=yes", "CPUQuotaPerSecUSec=infinity",
	}, "\n") + "\n"
	return primitives.Output{Stdout: []byte(show)}, nil
}

func TestResultCanaryNeverReachesOutbox(t *testing.T) {
	t.Parallel()
	c := gateCanary()
	req := &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceRestart{
		ServiceRestart: &wardenv1.ServiceRestartRequest{Unit: "nginx.service"}}}
	pr := primitives.NewServiceRestart(canarySystemctl{canary: c}).Run(context.Background(), req,
		primitives.Scope{Categories: []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_WEB}})
	if pr.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED || pr.GetResult().GetServiceRestart().GetBefore() == nil {
		t.Fatalf("P11 over the canary systemctl: %v; the test needs a SUCCEEDED result with a typed result", pr)
	}
	prim := fwdMarshal(t, pr)
	if bytes.Contains(prim, []byte(c)) || bytes.Contains(prim, []byte(strings.ToLower(c))) {
		t.Fatal("canary already in the executor's PrimitiveResult bytes")
	}

	var mu sync.Mutex
	var stored [][]byte
	rd := agentredact.NewRedactor()
	relay := agent.NewRelay(agent.RelayConfig{
		Scan:   rd.Scan,
		Redact: agentredact.New(rd, nil).RedactResult,
		Enqueue: func(p *agentapiv1.OutboxPayload) (uint64, error) {
			b, err := proto.Marshal(p)
			if err != nil {
				return 0, err
			}
			mu.Lock()
			stored = append(stored, b)
			mu.Unlock()
			return uint64(len(stored)), nil
		},
	})
	done := relay.OnSent(ipc.TypeExecute)
	done(ipc.Reply{Type: 0x82, Signed: container(t, resultBytes(t, bootID(9), 1)), PrimitiveResult: prim}, nil)
	relay.Flush()

	mu.Lock()
	defer mu.Unlock()
	if len(stored) != 1 {
		t.Fatalf("outbox holds %d payloads, want the one signed reply", len(stored))
	}
	for _, b := range stored {
		if bytes.Contains(b, []byte(c)) || bytes.Contains(b, []byte(strings.ToLower(c))) {
			t.Fatal("canary in the outbox bytes")
		}
	}
	var p agentapiv1.OutboxPayload
	if err := proto.Unmarshal(stored[0], &p); err != nil {
		t.Fatal(err)
	}
	sr := p.GetSignedReply()
	if sr.GetPrimitiveResultOmitted() || sr.GetPrimitiveResult().GetResult().GetServiceRestart().GetBefore() == nil {
		t.Fatalf("typed result omitted (%v): R35 forwards the redacted typed result", sr.GetPrimitiveResultOmittedReason())
	}
}
