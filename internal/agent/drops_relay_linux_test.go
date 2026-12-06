package agent_test

import (
	"testing"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	iredact "github.com/nofal82/warden-agent/internal/redact"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// Security review of #101, MEDIUM: every typed result omitted for
// REDACTION reaches redact_drops exactly once (redaction §4.6a), whether
// the redaction pipeline refused it (counted there) or it never reached
// the pipeline or failed after it (counted by the relay). The production
// sum, HealthDrops(pipe.Drops, relay.Drops), is what is checked.
func TestTypedResultOmissionsCountedOnce(t *testing.T) {
	t.Parallel()
	enabled := fwdMarshal(t, gateRestart())
	notEnabled := fwdMarshal(t, gatePrimitive(&wardenv1.TypedResult{Result: &wardenv1.TypedResult_FsUsage{FsUsage: &wardenv1.FsUsageResult{FsType: "ext4"}}}))
	cases := []struct {
		name     string
		prim     []byte
		noRedact bool
		want     string
	}{
		{"malformed result bytes (never reach the pipeline)", []byte("FAKE-NOT-A-PRIMITIVE-RESULT"), false, "REDACT_CLASS_T_TEXT=1 "},
		{"variant not enabled (refused and counted by the pipeline)", notEnabled, false, "REDACT_CLASS_T_TEXT=1 "},
		{"no redaction configured", enabled, true, "REDACT_CLASS_T_TEXT=1 "},
		{"enabled and clean: forwarded, nothing counted", enabled, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pipe := iredact.New(iredact.NewRedactor(), nil)
			cfg := agent.RelayConfig{Scan: noMatch, Hold: time.Millisecond,
				Enqueue: func(*agentapiv1.OutboxPayload) (uint64, error) { return 1, nil }}
			if !tc.noRedact {
				cfg.Redact = pipe.RedactResult
			}
			r := agent.NewRelay(cfg)
			signed := container(t, resultBytes(t, bootID(7), 11))
			r.OnSent(ipc.TypeExecute)(ipc.Reply{Type: 0x82, Signed: signed, PrimitiveResult: tc.prim}, nil)
			if got := dropString(agent.HealthDrops(pipe.Drops, r.Drops)()); got != tc.want {
				t.Fatalf("redact_drops = %q, want %q", got, tc.want)
			}
		})
	}
}

// R18: an undecodable unsigned body and a relay with no scan at all are
// withheld, and each counts as UNSIGNED_BODY.
func TestRelayDropsUnsignedBodyEdges(t *testing.T) {
	t.Parallel()
	enq := func(*agentapiv1.OutboxPayload) (uint64, error) { return 1, nil }
	for name, tc := range map[string]struct {
		scan agent.ScanFunc
		body []byte
	}{
		"undecodable body": {noMatch, []byte("FAKE-NOT-A-STATUS")},
		"no scan":          {nil, statusBytes(t, bootID(9), 1, nil)},
	} {
		r := agent.NewRelay(agent.RelayConfig{Scan: tc.scan, Hold: time.Millisecond, Enqueue: enq})
		r.OnSent(ipc.TypeStatus)(ipc.Reply{Type: 0x81, UnsignedBody: tc.body}, nil)
		if got := dropString(r.Drops()); got != "REDACT_CLASS_UNSIGNED_BODY=1 " {
			t.Errorf("%s: Drops = %q, want one UNSIGNED_BODY", name, got)
		}
	}
}

// R41a: the health goroutine may read the drops while replies are
// counted (run with -race).
func TestHealthDropsConcurrent(t *testing.T) {
	t.Parallel()
	pipe := iredact.New(iredact.NewRedactor(), nil)
	r := agent.NewRelay(agent.RelayConfig{Scan: noMatch, Redact: pipe.RedactResult, Hold: time.Millisecond,
		Enqueue: func(*agentapiv1.OutboxPayload) (uint64, error) { return 1, nil }})
	read := agent.HealthDrops(pipe.Drops, r.Drops)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 200 {
			_ = read()
		}
	}()
	signed := container(t, resultBytes(t, bootID(7), 11))
	for range 50 {
		r.OnSent(ipc.TypeExecute)(ipc.Reply{Type: 0x82, Signed: signed, PrimitiveResult: []byte("FAKE-BAD")}, nil)
	}
	<-done
	if got := dropString(read()); got != "REDACT_CLASS_T_TEXT=50 " {
		t.Fatalf("redact_drops = %q, want 50 T_TEXT", got)
	}
}
