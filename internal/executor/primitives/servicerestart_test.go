//go:build wardentest

package primitives

// Attack tests for P11 service.restart (issue #78; typed-action-catalog
// R5, R6, R6a, R7–R10, §4.2, §4.2.1, §4.2.3, §4.4 P11, §4.5, §4.7, §4.8,
// §4.8.1, §5.1 step 4, §7 MAX_CHILD_OUTPUT). Written before the
// implementation: they fail to compile until the API of the #78 brief
// exists. No key or secret appears here.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// --- fake systemctl ---

type call struct {
	args []string
}

type reply struct {
	out   Output
	err   error
	block bool // wait for the context, then return its error
}

// fakeSys answers calls in order and records each argument slice.
type fakeSys struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []call
	replies []reply
}

func (f *fakeSys) Run(ctx context.Context, args ...string) (Output, error) {
	f.mu.Lock()
	f.calls = append(f.calls, call{append([]string(nil), args...)})
	n := len(f.calls)
	f.mu.Unlock()
	if n > len(f.replies) {
		f.t.Errorf("unexpected call %d: %q", n, args)
		return Output{}, errors.New("unexpected call")
	}
	r := f.replies[n-1]
	if r.block {
		<-ctx.Done()
		return Output{}, fmt.Errorf("fake systemctl: %w", ctx.Err())
	}
	return r.out, r.err
}

func (f *fakeSys) got() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, 0, len(f.calls))
	for _, c := range f.calls {
		out = append(out, c.args)
	}
	return out
}

// noIO fails the test if anything is started: Validate is static.
type noIO struct{ t *testing.T }

func (n noIO) Run(context.Context, ...string) (Output, error) {
	n.t.Error("Validate started a process")
	return Output{}, errors.New("no I/O allowed")
}

// show is a well-formed `systemctl show` answer for the 16 properties
// (round 6 item 21 adds ConsistsOf and BoundBy, empty by default); over
// replaces values, and del removes lines.
func show(over map[string]string, del ...string) []byte {
	base := [][2]string{
		{"Id", "nginx.service"}, {"Names", "nginx.service"}, {"LoadState", "loaded"},
		{"UnitFileState", "enabled"}, {"ActiveState", "active"}, {"Type", "forking"},
		{"ConsistsOf", ""}, {"BoundBy", ""},
		{"SubState", "running"}, {"Result", "success"}, {"NRestarts", "0"},
		{"ExecMainStatus", "0"}, {"ExecMainPID", "1234"},
		{"ActiveEnterTimestampMonotonic", "5000000"}, {"CanReload", "yes"},
		{"CPUQuotaPerSecUSec", "200ms"},
	}
	var sb strings.Builder
	for _, kv := range base {
		if slices.Contains(del, kv[0]) {
			continue
		}
		v := kv[1]
		if o, ok := over[kv[0]]; ok {
			v = o
		}
		fmt.Fprintf(&sb, "%s=%s\n", kv[0], v)
	}
	return []byte(sb.String())
}

func restartReq(unit string) *wardenv1.TypedRequest {
	return &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceRestart{ServiceRestart: &wardenv1.ServiceRestartRequest{Unit: unit}}}
}

func showArgs(unit string) []string {
	return []string{"show", "--property=" + ShowProperties, "--", unit}
}

var (
	catWeb = []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_WEB}
	catDB  = []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_DATABASE}
	catAll = []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_ALL}
	catAdm = []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_ADMIN_LISTED}
)

// --- Validate (check 20: static, no I/O) ---

func TestServiceRestartValidate(t *testing.T) {
	p := NewServiceRestart(noIO{t})
	cases := []struct {
		name string
		req  *wardenv1.TypedRequest
		ok   bool
	}{
		{"accepted", restartReq("nginx.service"), true},
		{"empty unit", restartReq(""), false},
		{"option injection", restartReq("-x.service"), false},
		{"dot-dot", restartReq("a..b.service"), false},
		{"backslash escape", restartReq(`a\x2d.service`), false},
		{"not a service unit", restartReq("nginx.socket"), false},
		{"name one over the pattern maximum", restartReq("a" + strings.Repeat("b", 241) + ".service"), false},
		{"other oneof member", &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceStatus{ServiceStatus: &wardenv1.ServiceStatusRequest{Unit: "nginx.service"}}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := p.Validate(c.req); (err == nil) != c.ok {
				t.Fatalf("Validate(%v) = %v, want ok=%v", c.req, err, c.ok)
			}
		})
	}
}

func FuzzServiceRestartValidate(f *testing.F) {
	for _, s := range []string{"nginx.service", "-x.service", "a..b.service", `a\x2d.service`, "a;b.service", "a b.service",
		"a\x00.service", "nginx.service\n", "../etc.service", strings.Repeat("a", 250) + ".service"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, unit string) {
		if err := NewServiceRestart(noIO{t}).Validate(restartReq(unit)); err != nil {
			return
		}
		if len(unit) > 256 || strings.HasPrefix(unit, "-") || strings.Contains(unit, "..") || strings.ContainsAny(unit, "\\ \n\x00;|&$`/") ||
			!strings.HasSuffix(unit, ".service") {
			t.Fatalf("accepted %q", unit)
		}
	})
}

// --- ParseShow (strict decoder of systemctl output) ---

func TestParseShow(t *testing.T) {
	dup := append(show(nil), []byte("ActiveState=failed\n")...)
	extra := append(show(nil), []byte("MainPID=1\n")...)
	cases := []struct {
		name string
		in   []byte
		ok   bool
		chk  func(*testing.T, Unit)
	}{
		{"valid, 200ms quota", show(nil), true, func(t *testing.T, u Unit) {
			s := u.Status
			if u.ID != "nginx.service" || u.LoadState != "loaded" || u.ActiveState != "active" || u.Type != "forking" ||
				!slices.Equal(u.Names, []string{"nginx.service"}) || s == nil ||
				s.GetActiveState() != wardenv1.UnitActiveState_UNIT_ACTIVE_STATE_ACTIVE ||
				s.GetSubState() != wardenv1.ServiceSubState_SERVICE_SUB_STATE_RUNNING ||
				s.GetExecMainPid() != 1234 || !s.GetCanReload() || s.GetCpuQuotaPerSecUsec() != 200_000 ||
				s.GetActiveEnterTimestampMonotonic() != 5_000_000 {
				t.Fatalf("parsed %+v / %v", u, s)
			}
		}},
		{"unknown state word is UNKNOWN, never raw text", show(map[string]string{"ActiveState": "exploding"}), true, func(t *testing.T, u Unit) {
			if u.Status.GetActiveState() != wardenv1.UnitActiveState_UNIT_ACTIVE_STATE_UNKNOWN {
				t.Fatalf("ActiveState %v", u.Status.GetActiveState())
			}
		}},
		{"missing property", show(nil, "Type"), false, nil},
		{"duplicate property", dup, false, nil},
		{"extra property", extra, false, nil},
		{"NRestarts above uint32", show(map[string]string{"NRestarts": "4294967296"}), false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, err := ParseShow(c.in)
			if (err == nil) != c.ok {
				t.Fatalf("ParseShow err = %v, want ok=%v", err, c.ok)
			}
			if c.chk != nil {
				c.chk(t, u)
			}
		})
	}
}

func FuzzParseShow(f *testing.F) {
	f.Add(show(nil))
	f.Add(show(map[string]string{"CPUQuotaPerSecUSec": "1.500000s"}))
	f.Add(show(map[string]string{"Id": "sshd.service;reboot"}))
	f.Add(append(show(nil), []byte("Id=sshd.service\n")...))
	f.Add([]byte("Id\n"))
	f.Add(show(map[string]string{"ExecMainPID": "-1"}))
	// Round 6 items 21 and 23: the two listed-unit properties and the
	// quota forms.
	f.Add(show(map[string]string{"ConsistsOf": "sshd.service", "BoundBy": "getty@tty1.service wg-quick@wg0.service"}))
	f.Add(show(map[string]string{"ConsistsOf": "a.service\x00;reboot", "BoundBy": strings.Repeat("x.service ", 300)}))
	f.Add(append(show(nil), []byte("ConsistsOf=sshd.service\n")...))
	f.Add(show(nil, "BoundBy"))
	f.Add(show(nil, "ConsistsOf", "BoundBy"))
	f.Add(show(map[string]string{"CPUQuotaPerSecUSec": "infinityx"}))
	f.Add(show(map[string]string{"CPUQuotaPerSecUSec": "-1s"}))
	f.Fuzz(func(t *testing.T, b []byte) {
		u, err := ParseShow(b)
		if err != nil {
			return
		}
		if u.Status == nil || u.ID == "" {
			t.Fatalf("accepted output without Id or status: %q", b)
		}
		if _, err := ParseShow(b); err != nil {
			t.Fatal("ParseShow is not deterministic")
		}
		// Item 21: a protected listed unit (or its template) is never allowed
		// (step 1 may refuse it first as TARGET_NOT_FOUND).
		for _, n := range slices.Concat(u.ConsistsOf, u.BoundBy) {
			if (Protected(n) || Protected(template(n))) && Resolve(u, Scope{Categories: catAll}) == Allowed {
				t.Fatalf("listed protected unit %q not refused: %q", n, b)
			}
		}
	})
}

// --- Resolve (§4.2.1 steps 1–3, R6, R6a) ---

func unit(id, active, typ string, names ...string) Unit {
	if len(names) == 0 {
		names = []string{id}
	}
	return Unit{ID: id, LoadState: "loaded", UnitFileState: "enabled", ActiveState: active, Type: typ, Names: names}
}

func TestResolve(t *testing.T) {
	cases := []struct {
		name string
		u    Unit
		sc   Scope
		want Refusal
	}{
		{"canonical Id failing the unit pattern (security review)", unit("-x.service", "active", "simple"), Scope{Categories: catAll, AdminListed: []string{"-x.service"}}, TargetNotFound},
		{"inactive oneshot: no P11 exception", unit("nginx.service", "inactive", "oneshot"), Scope{Categories: catWeb}, TargetNotFound},
		{"protected alias in Names", unit("nginx.service", "active", "forking", "nginx.service", "sshd.service"), Scope{Categories: catWeb}, TargetProtected},
		{"protected template", unit("wg-quick@wg0.service", "active", "oneshot"), Scope{Categories: catAll, AdminListed: []string{"wg-quick@wg0.service"}}, TargetProtected},
		{"docker protected despite ALL and admin list", unit("docker.service", "active", "notify"), Scope{Categories: catAll, AdminListed: []string{"docker.service"}}, TargetProtected},
		{"web unit under DATABASE only", unit("nginx.service", "active", "forking"), Scope{Categories: catDB}, TargetNotAllowed},
		{"alias allowed, canonical Id not", unit("other.service", "active", "simple", "other.service", "nginx.service"), Scope{Categories: catWeb}, TargetNotAllowed},
		{"bare template never matches", unit("mariadb@.service", "active", "simple"), Scope{Categories: catDB}, TargetNotAllowed},
		{"database cluster instance, failed", unit("postgresql@14-main.service", "failed", "forking"), Scope{Categories: catDB}, Allowed},
		{"admin-listed exact Id", unit("myapp.service", "active", "simple"), Scope{Categories: catAdm, AdminListed: []string{"myapp.service"}}, Allowed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Resolve(c.u, c.sc); got != c.want {
				t.Fatalf("Resolve(%+v, %+v) = %v, want %v", c.u, c.sc, got, c.want)
			}
		})
	}
}

// --- Run ---

func runP11(t *testing.T, f *fakeSys, unitName string, sc Scope, d time.Duration) *wardenv1.PrimitiveResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	r := NewServiceRestart(f).Run(ctx, restartReq(unitName), sc)
	if r == nil {
		t.Fatal("Run returned nil")
	}
	return r
}

func TestServiceRestartRun(t *testing.T) {
	web := Scope{Categories: catWeb}
	t.Run("refused target is never restarted", func(t *testing.T) {
		f := &fakeSys{t: t, replies: []reply{{out: Output{Stdout: show(map[string]string{"ActiveState": "inactive"})}}}}
		r := runP11(t, f, "nginx.service", web, 5*time.Second)
		if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED || r.GetErrorCode() != 0 || r.GetResult() != nil {
			t.Fatalf("result %v", r)
		}
		if got := f.got(); len(got) != 1 || !slices.Equal(got[0], showArgs("nginx.service")) {
			t.Fatalf("calls %q, want only the show", got)
		}
	})
	t.Run("acts on the canonical Id; before and after", func(t *testing.T) {
		before := show(map[string]string{"Names": "nginx.service web.service"})
		after := show(map[string]string{"Names": "nginx.service web.service", "ExecMainPID": "4321", "NRestarts": "1"})
		f := &fakeSys{t: t, replies: []reply{{out: Output{Stdout: before}}, {out: Output{}}, {out: Output{Stdout: after}}}}
		r := runP11(t, f, "web.service", web, 5*time.Second)
		want := [][]string{showArgs("web.service"), {"restart", "--", "nginx.service"}, showArgs("nginx.service")}
		if got := f.got(); !slices.EqualFunc(got, want, slices.Equal[[]string]) {
			t.Fatalf("calls %q, want %q", got, want)
		}
		sr := r.GetResult().GetServiceRestart()
		if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED || r.ExitStatus == nil || r.GetExitStatus() != 0 ||
			sr.GetBefore().GetExecMainPid() != 1234 || sr.GetAfter().GetExecMainPid() != 4321 || sr.GetAfter().GetNRestarts() != 1 {
			t.Fatalf("result %v", r)
		}
	})
	t.Run("status read failing after a successful restart stays SUCCEEDED (security review)", func(t *testing.T) {
		f := &fakeSys{t: t, replies: []reply{{out: Output{Stdout: show(nil)}}, {out: Output{}}, {out: Output{Exit: 1}}}}
		r := runP11(t, f, "nginx.service", web, 5*time.Second)
		if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED || r.GetResult().GetServiceRestart().GetBefore() == nil ||
			r.GetResult().GetServiceRestart().GetAfter() != nil {
			t.Fatalf("result %v", r)
		}
	})
	t.Run("restart exit 1", func(t *testing.T) {
		f := &fakeSys{t: t, replies: []reply{{out: Output{Stdout: show(nil)}}, {out: Output{Exit: 1}}}}
		r := runP11(t, f, "nginx.service", web, 5*time.Second)
		if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED || r.GetErrorCode() != wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_EXIT_NONZERO ||
			r.ExitStatus == nil || r.GetExitStatus() != 1 || r.GetResult() != nil {
			t.Fatalf("result %v", r)
		}
	})
	t.Run("deadline is TIMED_OUT", func(t *testing.T) {
		f := &fakeSys{t: t, replies: []reply{{out: Output{Stdout: show(nil)}}, {block: true}}}
		r := runP11(t, f, "nginx.service", web, 100*time.Millisecond)
		if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_TIMED_OUT || r.GetResult() != nil {
			t.Fatalf("result %v", r)
		}
	})
	t.Run("untrusted binary never starts", func(t *testing.T) {
		f := &fakeSys{t: t, replies: []reply{{err: fmt.Errorf("systemctl: %w", ErrUntrusted)}}}
		r := runP11(t, f, "nginx.service", web, 5*time.Second)
		if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED || r.GetErrorCode() != 0 || r.ExitStatus != nil || r.GetResult() != nil {
			t.Fatalf("result %v", r)
		}
		if len(f.got()) != 1 {
			t.Fatalf("calls after an R8 refusal: %q", f.got())
		}
	})
}

// --- Binary (real exec; R8, §4.7, §7) ---

// trustedDir is a fresh directory in the package directory: its parents
// are not group- or other-writable, unlike the system temp directory.
func trustedDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp(".", "binary-test-")
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(abs) })
	return abs
}

// copyBin copies a system ELF into dir with mode 0755.
func copyBin(t *testing.T, dir, src string) string {
	t.Helper()
	in, err := os.Open(src) // #nosec G304 -- fixed system binary paths
	if err != nil {
		t.Skipf("%s not available: %v", src, err)
	}
	defer func() { _ = in.Close() }()
	dst := filepath.Join(dir, filepath.Base(src))
	out, err := os.OpenFile(filepath.Clean(dst), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dst, 0o755); err != nil { // #nosec G302 -- an executable test copy, not writable by others
		t.Fatal(err)
	}
	return dst
}

func owner() uint32 { return uint32(os.Getuid()) } // #nosec G115 -- a uid fits in uint32

func TestBinaryR8Refusals(t *testing.T) {
	cases := []struct {
		name string
		path func(t *testing.T, dir string) string
	}{
		{"script with #!", func(t *testing.T, dir string) string {
			p := filepath.Join(dir, "script")
			if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"symlink to a trusted ELF", func(t *testing.T, dir string) string {
			p := filepath.Join(dir, "link")
			if err := os.Symlink(copyBin(t, dir, "/bin/true"), p); err != nil {
				t.Fatal(err)
			}
			return p
		}},
		{"ELF in a group-writable directory", func(t *testing.T, dir string) string {
			sub := filepath.Join(dir, "gw")
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(sub, 0o770); err != nil { // #nosec G302 -- the attack under test
				t.Fatal(err)
			}
			return copyBin(t, sub, "/bin/true")
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.path(t, trustedDir(t))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := (Binary{Path: p, Owner: owner()}).Run(ctx); !errors.Is(err, ErrUntrusted) {
				t.Fatalf("Run(%s) err = %v, want ErrUntrusted", p, err)
			}
		})
	}
}

func TestBinaryEnvAndStdin(t *testing.T) {
	dir := trustedDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := (Binary{Path: copyBin(t, dir, "/usr/bin/env"), Owner: owner()}).Run(ctx)
	if err != nil || out.Exit != 0 {
		t.Fatalf("env: %v exit %d", err, out.Exit)
	}
	lines := strings.Fields(string(out.Stdout))
	slices.Sort(lines)
	if want := []string{"LANG=C.UTF-8", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}; !slices.Equal(lines, want) {
		t.Fatalf("child environment %q, want exactly %q", lines, want)
	}
	// cat with no argument reads stdin: only /dev/null ends it at once.
	out, err = (Binary{Path: copyBin(t, dir, "/bin/cat"), Owner: owner()}).Run(ctx)
	if err != nil || out.Exit != 0 || len(out.Stdout) != 0 {
		t.Fatalf("cat: %v exit %d stdout %q (stdin is not /dev/null?)", err, out.Exit, out.Stdout)
	}
}

func TestBinaryDeadlineKills(t *testing.T) {
	dir := trustedDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := (Binary{Path: copyBin(t, dir, "/bin/sleep"), Owner: owner()}).Run(ctx, "30")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Run returned after %v: the child was not killed at the deadline", d)
	}
}

// --- registry ---

func TestDefault(t *testing.T) {
	set := Default()
	p, ok := set[wardenv1.Primitive_PRIMITIVE_SERVICE_RESTART]
	if len(set) != 1 || !ok || p.Class() != wardenv1.PrimitiveClass_PRIMITIVE_CLASS_ACT || p.Timeout() != 120*time.Second {
		t.Fatalf("Default() = %v", set)
	}
}

// labLines is real lab output, one property per line, in systemd's own
// order (not the requested order).
func labLines(s string) []byte { return []byte(strings.ReplaceAll(s, " ", "\n") + "\n") }

// TestParseShowLabGolden: the 14-property show output captured on the lab
// servers (Ubuntu 22.04 nginx; Rocky 8.10, systemd 239, httpd) parses in
// systemd's order, with CPUQuotaPerSecUSec=infinity read as 0 (no limit).
// Round 6 item 21 added ConsistsOf and BoundBy to the call; the captures
// predate it, so the two lines are appended empty (systemd prints an
// empty list as "Key=").
func TestParseShowLabGolden(t *testing.T) {
	cases := []struct {
		name, out, id string
		pid           uint32
		mono          uint64
	}{
		{"lab-ubuntu nginx", "Type=forking Result=success NRestarts=0 ExecMainPID=53023 ExecMainStatus=0 CPUQuotaPerSecUSec=infinity Id=nginx.service Names=nginx.service LoadState=loaded ActiveState=active SubState=running UnitFileState=enabled ActiveEnterTimestampMonotonic=389936522242 CanReload=yes ConsistsOf= BoundBy=",
			"nginx.service", 53023, 389936522242},
		{"lab-rocky httpd", "Type=notify Result=success NRestarts=0 ExecMainPID=785 ExecMainStatus=0 CPUQuotaPerSecUSec=infinity Id=httpd.service Names=httpd.service LoadState=loaded ActiveState=active SubState=running UnitFileState=enabled ActiveEnterTimestampMonotonic=11077646 CanReload=yes ConsistsOf= BoundBy=",
			"httpd.service", 785, 11077646},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, err := ParseShow(labLines(c.out))
			if err != nil {
				t.Fatalf("ParseShow: %v", err)
			}
			s := u.Status
			if u.ID != c.id || !slices.Equal(u.Names, []string{c.id}) || u.LoadState != "loaded" || u.UnitFileState != "enabled" ||
				s.GetActiveState() != wardenv1.UnitActiveState_UNIT_ACTIVE_STATE_ACTIVE ||
				s.GetSubState() != wardenv1.ServiceSubState_SERVICE_SUB_STATE_RUNNING ||
				s.GetResult() != wardenv1.ServiceRunResult_SERVICE_RUN_RESULT_SUCCESS || s.GetExecMainPid() != c.pid ||
				s.GetActiveEnterTimestampMonotonic() != c.mono || !s.GetCanReload() || s.GetCpuQuotaPerSecUsec() != 0 {
				t.Fatalf("parsed %+v / %v", u, s)
			}
			if Resolve(u, Scope{Categories: catWeb}) != Allowed {
				t.Fatal("lab unit refused under WEB")
			}
		})
	}
}
