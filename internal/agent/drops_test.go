package agent_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"testing"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/ipc"
	"github.com/nofal82/warden-agent/redact"
)

const (
	cTText    = agentapiv1.RedactClass_REDACT_CLASS_T_TEXT
	cEText    = agentapiv1.RedactClass_REDACT_CLASS_E_TEXT
	cTName    = agentapiv1.RedactClass_REDACT_CLASS_T_NAME
	cUnsigned = agentapiv1.RedactClass_REDACT_CLASS_UNSIGNED_BODY
)

// drops is a source returning (class, count) pairs in the given order.
func drops(kv ...any) func() []*agentapiv1.RedactDropCount {
	var out []*agentapiv1.RedactDropCount
	var class agentapiv1.RedactClass
	for i, v := range kv {
		if i%2 == 0 {
			class = v.(agentapiv1.RedactClass)
			continue
		}
		out = append(out, &agentapiv1.RedactDropCount{Class: class, Dropped: v.(uint64)})
	}
	return func() []*agentapiv1.RedactDropCount { return out }
}

func dropString(d []*agentapiv1.RedactDropCount) string {
	s := ""
	for _, x := range d {
		s += fmt.Sprintf("%s=%d ", x.GetClass(), x.GetDropped())
	}
	return s
}

// redaction §4.6a, R41a: one entry per class with drops, summed over the
// sources, sorted by class, capped at 2^40; empty classes, nil sources
// and classes outside the wire enum are left out.
func TestHealthDrops(t *testing.T) {
	t.Parallel()
	const cap40 = uint64(1) << 40
	cases := []struct {
		name string
		src  []func() []*agentapiv1.RedactDropCount
		want string
	}{
		{"one class from two sources is summed",
			[]func() []*agentapiv1.RedactDropCount{drops(cTText, uint64(2), cEText, uint64(1)), drops(cTText, uint64(3), cUnsigned, uint64(4))},
			"REDACT_CLASS_T_TEXT=5 REDACT_CLASS_E_TEXT=1 REDACT_CLASS_UNSIGNED_BODY=4 "},
		{"sorted by class", []func() []*agentapiv1.RedactDropCount{drops(cUnsigned, uint64(1), cTName, uint64(1))},
			"REDACT_CLASS_T_NAME=1 REDACT_CLASS_UNSIGNED_BODY=1 "},
		{"zero left out", []func() []*agentapiv1.RedactDropCount{drops(cTText, uint64(0), cEText, uint64(1))}, "REDACT_CLASS_E_TEXT=1 "},
		{"nil sources skipped", []func() []*agentapiv1.RedactDropCount{nil, drops(cEText, uint64(1)), nil}, "REDACT_CLASS_E_TEXT=1 "},
		{"no sources", nil, ""},
		{"cap at 2^40", []func() []*agentapiv1.RedactDropCount{drops(cTText, cap40), drops(cTText, uint64(5))}, fmt.Sprintf("REDACT_CLASS_T_TEXT=%d ", cap40)},
		{"no uint64 wrap", []func() []*agentapiv1.RedactDropCount{drops(cTText, uint64(math.MaxUint64)), drops(cTText, uint64(2))}, fmt.Sprintf("REDACT_CLASS_T_TEXT=%d ", cap40)},
		{"unknown classes left out", []func() []*agentapiv1.RedactDropCount{drops(agentapiv1.RedactClass(0), uint64(1), agentapiv1.RedactClass(99), uint64(1), cEText, uint64(1))}, "REDACT_CLASS_E_TEXT=1 "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := dropString(agent.HealthDrops(tc.src...)()); got != tc.want {
				t.Fatalf("HealthDrops = %q, want %q", got, tc.want)
			}
		})
	}
}

// R18, §4.6a: every withheld unsigned body counts once as UNSIGNED_BODY,
// whatever its reason; a forwarded body counts nothing.
func TestRelayDropsUnsignedBody(t *testing.T) {
	t.Parallel()
	enq := func(*agentapiv1.OutboxPayload) (uint64, error) { return 1, nil }
	scans := map[string]agent.ScanFunc{
		"match":             func(context.Context, string) (bool, error) { return true, nil },
		"error":             func(context.Context, string) (bool, error) { return false, errors.New("FAKE-SCAN-ERROR") },
		"rules unavailable": func(context.Context, string) (bool, error) { return false, redact.ErrRulesUnavailable },
	}
	for name, scan := range scans {
		r := agent.NewRelay(agent.RelayConfig{Scan: scan, Hold: time.Millisecond, Enqueue: enq})
		r.OnSent(ipc.TypeStatus)(ipc.Reply{Type: 0x81, UnsignedBody: statusBytes(t, bootID(9), 1, nil)}, nil)
		if got := dropString(r.Drops()); got != "REDACT_CLASS_UNSIGNED_BODY=1 " {
			t.Errorf("%s: Drops = %q, want one UNSIGNED_BODY", name, got)
		}
	}
	clean := agent.NewRelay(agent.RelayConfig{Scan: noMatch, Hold: time.Millisecond, Enqueue: enq})
	clean.OnSent(ipc.TypeStatus)(ipc.Reply{Type: 0x81, UnsignedBody: statusBytes(t, bootID(9), 1, nil)}, nil)
	clean.OnSent(ipc.TypeStatus)(signedStatus(t, bootID(9), 2), nil)
	if got := clean.Drops(); len(got) != 0 {
		t.Errorf("forwarded bodies: Drops = %q, want none", dropString(got))
	}
}

// R41a: the health report carries the drops of every source: log
// collection and the executor link together.
func TestServeReportsAllRedactDrops(t *testing.T) {
	t.Parallel()
	f, deps := newFixture(t, withToken())
	deps.Enroll = func(context.Context, *identity.StateDir, identity.EnrollInput, identity.EnrollFunc) (identity.Identity, error) {
		return enrolledIdentity(t), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := withServe(f, &deps, cancel, 1)
	deps.StartLogs = func(context.Context, string, string, *slog.Logger) (agent.Telemetry, error) {
		return agent.Telemetry{Drops: drops(cEText, uint64(1), cTText, uint64(1))}, nil
	}
	deps.Executor = func(context.Context, []byte, func() bool, *slog.Logger) agent.ExecutorLink {
		return agent.ExecutorLink{Available: func() bool { return true }, Drops: drops(cTText, uint64(2), cUnsigned, uint64(3))}
	}
	if err := agent.Serve(ctx, deps); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Serve = %v", err)
	}
	if s.cfg.RedactDrops == nil {
		t.Fatal("RedactDrops not set")
	}
	want := "REDACT_CLASS_T_TEXT=3 REDACT_CLASS_E_TEXT=1 REDACT_CLASS_UNSIGNED_BODY=3 "
	if got := dropString(s.cfg.RedactDrops()); got != want {
		t.Fatalf("RedactDrops = %q, want %q", got, want)
	}
}
