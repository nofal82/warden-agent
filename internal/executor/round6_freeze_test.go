//go:build wardentest

package executor

// Round 6 item 20 at the executor level (issue #109; typed-action-catalog
// §4.6, action-envelope R42): a refused target counts as a failure toward
// the freeze. The real P11 runs over a fake systemctl whose target lists
// a protected unit in ConsistsOf (item 21), so this fails until both are
// implemented. No key or secret appears here.

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/primitives"
)

// protectedPartSys answers every `systemctl show` with nginx.service
// whose ConsistsOf lists sshd.service, and counts any other call.
type protectedPartSys struct{ shows, others atomic.Int32 }

func (f *protectedPartSys) Run(_ context.Context, args ...string) (primitives.Output, error) {
	if len(args) == 0 || args[0] != "show" {
		f.others.Add(1)
		return primitives.Output{}, nil
	}
	f.shows.Add(1)
	kv := map[string]string{
		"Id": "nginx.service", "Names": "nginx.service", "LoadState": "loaded", "UnitFileState": "enabled",
		"ActiveState": "active", "Type": "forking", "ConsistsOf": "sshd.service", "BoundBy": "",
		"SubState": "running", "Result": "success", "NRestarts": "0", "ExecMainStatus": "0", "ExecMainPID": "1234",
		"ActiveEnterTimestampMonotonic": "5000000", "CanReload": "yes", "CPUQuotaPerSecUSec": "infinity",
	}
	var sb strings.Builder
	// The §4.2.1 sixteen, in the union order (fixed here, not read from
	// ShowProperties, so the fake is the spec's reply).
	for _, k := range strings.Split("Id,Names,LoadState,UnitFileState,ActiveState,Type,ConsistsOf,BoundBy,SubState,Result,NRestarts,ExecMainStatus,ExecMainPID,ActiveEnterTimestampMonotonic,CanReload,CPUQuotaPerSecUSec", ",") {
		fmt.Fprintf(&sb, "%s=%s\n", k, kv[k])
	}
	return primitives.Output{Stdout: []byte(sb.String())}, nil
}

func TestExecuteRefusedTargetFreezes(t *testing.T) {
	logs := captureLogs(t)
	ef := newExecFix(t)
	sys := &protectedPartSys{}
	ef.prims[wardenv1.Primitive_PRIMITIVE_SERVICE_RESTART] = primitives.NewServiceRestart(sys)
	s := ef.start(fakeNow-10, nil)
	defer s.Close()
	for i := range 3 {
		ef.set(fakeNow + int64(i))
		o := ef.send(s, ef.srRestart())
		wantExecuted(t, o, psFailed)
		if o.body.GetPrimitiveErrorCode() != 0 || o.prim.GetErrorCode() != 0 || o.prim.GetResult() != nil {
			t.Fatalf("run %d: error code %v / %v, typed result %v; want none", i, o.body.GetPrimitiveErrorCode(), o.prim.GetErrorCode(), o.prim.GetResult())
		}
	}
	if n := sys.others.Load(); n != 0 {
		t.Fatalf("%d non-show systemctl calls: a refused target was acted on", n)
	}
	ts := ef.readTrust()
	if len(ts.GetFrozen()) != 1 || ts.GetFrozen()[0].GetPlaybookId() != "service-recover" {
		t.Fatalf("frozen %v, want service-recover after three refused runs (R42)", ts.GetFrozen())
	}
	wantRejected(t, ef.send(s, ef.srRestart()), rcFrozen)
	var warns int
	for _, l := range logs() {
		if l.level == slog.LevelWarn && strings.Contains(l.text, "outcome=TARGET_PROTECTED") {
			warns++
		}
	}
	if warns != 3 {
		t.Fatalf("%d WARN records with outcome=TARGET_PROTECTED, want 3", warns)
	}
}
