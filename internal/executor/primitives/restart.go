package primitives

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// unitRE is the §4.2 systemd service unit pattern.
var unitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,240}\.service$`)

var errInvalid = errors.New("request fails its static checks (typed-action-catalog R3, R4, §4.2)")

// serviceRestart is P11 over a systemctl Runner.
type serviceRestart struct{ sys Runner }

// NewServiceRestart is P11 `service.restart` (act, 120 s).
func NewServiceRestart(sys Runner) Primitive { return serviceRestart{sys} }

// Default is the M2 registry: exactly one primitive (decision 0014).
func Default() Set {
	return Set{wardenv1.Primitive_PRIMITIVE_SERVICE_RESTART: NewServiceRestart(Binary{Path: SystemctlPath})}
}

func (serviceRestart) Class() wardenv1.PrimitiveClass {
	return wardenv1.PrimitiveClass_PRIMITIVE_CLASS_ACT
}
func (serviceRestart) Timeout() time.Duration { return 120 * time.Second }

// Validate is static only (check 20 runs under the R20 mutex): the §4.2
// pattern, no "\" escapes and no "..".
func (serviceRestart) Validate(r *wardenv1.TypedRequest) error {
	u := r.GetServiceRestart().GetUnit()
	if !unitRE.MatchString(u) || strings.Contains(u, "..") {
		return errInvalid
	}
	return nil
}

// Run resolves the unit live (§4.2.1, R6, R6a) and acts only on the
// canonical Id of a unit that passed every check (§5.1 step 4).
func (p serviceRestart) Run(ctx context.Context, r *wardenv1.TypedRequest, sc Scope) *wardenv1.PrimitiveResult {
	before, res := p.show(ctx, r.GetServiceRestart().GetUnit())
	if res != nil {
		return res
	}
	if why := Resolve(before, sc); why != Allowed {
		slog.Warn("service.restart target refused; nothing changed", "outcome", why.String())
		return failed(0, nil) // OQ40 interim: FAILED, counts toward R42
	}
	out, err := p.sys.Run(ctx, "restart", "--", before.ID)
	if res := ran(out, err); res != nil {
		return res
	}
	// The restart exited 0, so the action succeeded; a failed status read
	// after it only leaves `after` absent, never a FAILED that counts
	// toward the R42 freeze.
	after, res := p.show(ctx, before.ID)
	if res != nil {
		slog.Warn("service.restart succeeded; the status read after it failed, so after is absent", "status", res.GetStatus().String())
	}
	return &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED, ExitStatus: new(int32),
		OutputTruncated: out.Truncated, Result: &wardenv1.TypedResult{Result: &wardenv1.TypedResult_ServiceRestart{
			ServiceRestart: &wardenv1.ServiceRestartResult{Before: before.Status, After: after.Status}}}}
}

// show is the one union `systemctl show` call (§4.2.1).
func (p serviceRestart) show(ctx context.Context, unit string) (Unit, *wardenv1.PrimitiveResult) {
	out, err := p.sys.Run(ctx, "show", "--property="+ShowProperties, "--", unit)
	if res := ran(out, err); res != nil {
		return Unit{}, res
	}
	u, err := ParseShow(out.Stdout)
	if err != nil || out.Truncated {
		return Unit{}, failed(0, nil)
	}
	return u, nil
}

// ran maps a program run that did not exit 0 to its result (R8, R10).
func ran(out Output, err error) *wardenv1.PrimitiveResult {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_TIMED_OUT}
	case err != nil:
		slog.Error("systemctl not started", "err", err)
		return &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED}
	case out.Exit != 0:
		c := int32(out.Exit) // #nosec G115 -- an exit status fits int32
		return failed(c, &c)
	}
	return nil
}

// failed is a FAILED result with no typed result; exit is the exit status
// of the program that ran (EXIT_NONZERO when it is not 0).
func failed(exit int32, nonzero *int32) *wardenv1.PrimitiveResult {
	r := &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED, ExitStatus: &exit}
	if nonzero != nil {
		r.ErrorCode = wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_EXIT_NONZERO
	}
	return r
}
