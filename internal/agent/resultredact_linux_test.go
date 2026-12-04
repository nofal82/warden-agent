package agent_test

// Exit gate 1, ledger half (issue #80): an EXECUTE reply's typed result
// goes through the real redaction pipeline (internal/redact RedactResult)
// before it reaches the outbox (agent-api R35, redaction R7, R38, R42).
// The canary is built from fragments at run time, never a literal.

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/ipc"
	agentredact "github.com/nofal82/warden-agent/internal/redact"
	pubredact "github.com/nofal82/warden-agent/redact"
)

func gateCanary() string { return "AKIA" + strings.Repeat("Q", 16) }

func gateStatus() *wardenv1.ServiceStatusResult {
	return &wardenv1.ServiceStatusResult{
		LoadState:   wardenv1.UnitLoadState_UNIT_LOAD_STATE_LOADED,
		ActiveState: wardenv1.UnitActiveState_UNIT_ACTIVE_STATE_ACTIVE,
		SubState:    wardenv1.ServiceSubState_SERVICE_SUB_STATE_RUNNING,
		Result:      wardenv1.ServiceRunResult_SERVICE_RUN_RESULT_SUCCESS,
	}
}

func gatePrimitive(tr *wardenv1.TypedResult) *wardenv1.PrimitiveResult {
	return &wardenv1.PrimitiveResult{
		Status:     wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED,
		StartedAt:  1,
		FinishedAt: 2,
		Result:     tr,
	}
}

func gateRestart() *wardenv1.PrimitiveResult {
	return gatePrimitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_ServiceRestart{
		ServiceRestart: &wardenv1.ServiceRestartResult{Before: gateStatus(), After: gateStatus()},
	}})
}

// restartWithUnknownCanary encodes a service_restart PrimitiveResult whose
// ServiceRestartResult carries the canary in unknown field 99, appended
// raw: PrimitiveResult{…, 7: TypedResult{11: ServiceRestartResult{1, 2, 99}}}.
func restartWithUnknownCanary(t *testing.T) []byte {
	t.Helper()
	srr := fwdMarshal(t, &wardenv1.ServiceRestartResult{Before: gateStatus(), After: gateStatus()})
	srr = protowire.AppendTag(srr, 99, protowire.BytesType)
	srr = protowire.AppendString(srr, "unit "+gateCanary()+" leaked")
	tr := protowire.AppendTag(nil, 11, protowire.BytesType)
	tr = protowire.AppendBytes(tr, srr)
	pr := gateRestart()
	pr.Result = nil
	b := fwdMarshal(t, pr)
	b = protowire.AppendTag(b, 7, protowire.BytesType)
	return protowire.AppendBytes(b, tr)
}

func realRedact() agent.RedactResultFunc {
	return agentredact.New(agentredact.NewRedactor(), nil).RedactResult
}

func rulesUnavailableRedact(t *testing.T) agent.RedactResultFunc {
	t.Helper()
	r := pubredact.New(pubredact.WithDeadline(time.Hour)) // out of range: fails closed (R42)
	if r.Err() == nil {
		t.Fatal("seam broken: redactor reports rules available")
	}
	return agentredact.New(r, nil).RedactResult
}

// TestGateCanaryLedger: the payload the outbox stores never carries the
// canary, a refused result is omitted with REDACTION, a clean
// service_restart result is forwarded, and the signed container is always
// the exact bytes received.
func TestGateCanaryLedger(t *testing.T) {
	c := gateCanary()
	const (
		red  = agentapiv1.OmitReason_OMIT_REASON_REDACTION
		none = agentapiv1.OmitReason_OMIT_REASON_UNSPECIFIED
	)
	webWithCanary := fwdMarshal(t, gatePrimitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_WebConfigTest{
		WebConfigTest: &wardenv1.WebConfigTestResult{Messages: []string{"nginx: emerg key " + c}},
	}}))
	cases := []struct {
		name   string
		prim   []byte
		redact func(t *testing.T) agent.RedactResultFunc
		want   agentapiv1.OmitReason
	}{
		{"canary in unknown field 99 of ServiceRestartResult", restartWithUnknownCanary(t), func(*testing.T) agent.RedactResultFunc { return realRedact() }, red},
		{"canary in a variant not enabled (web_config_test)", webWithCanary, func(*testing.T) agent.RedactResultFunc { return realRedact() }, red},
		{"clean service_restart while rules unavailable (R42)", fwdMarshal(t, gateRestart()), rulesUnavailableRedact, red},
		{"clean service_restart forwarded", fwdMarshal(t, gateRestart()), func(*testing.T) agent.RedactResultFunc { return realRedact() }, none},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signed := container(t, resultBytes(t, bootID(7), 11))
			p, err := agent.BuildReport(context.Background(), kindEnv,
				ipc.Reply{Type: 0x82, Signed: signed, PrimitiveResult: tc.prim}, noMatch, tc.redact(t))
			if err != nil {
				t.Fatalf("BuildReport: %v (the signed result must still be enqueued)", err)
			}
			stored := fwdMarshal(t, p)
			if bytes.Contains(stored, []byte(c)) {
				t.Fatal("canary in the outbox payload bytes")
			}
			sr := p.GetSignedReply()
			if !bytes.Equal(sr.GetSigned(), signed) {
				t.Fatal("signed container not the exact bytes received")
			}
			if tc.want == none {
				if sr.GetPrimitiveResultOmitted() || !proto.Equal(sr.GetPrimitiveResult(), gateRestart()) {
					t.Fatalf("result %v omitted=%v (%v); want it forwarded",
						sr.GetPrimitiveResult(), sr.GetPrimitiveResultOmitted(), sr.GetPrimitiveResultOmittedReason())
				}
				return
			}
			if !sr.GetPrimitiveResultOmitted() || sr.GetPrimitiveResultOmittedReason() != tc.want || sr.PrimitiveResult != nil {
				t.Fatalf("omitted=%v reason=%v result=%v; want omitted with %v and no result",
					sr.GetPrimitiveResultOmitted(), sr.GetPrimitiveResultOmittedReason(), sr.GetPrimitiveResult(), tc.want)
			}
		})
	}
}
