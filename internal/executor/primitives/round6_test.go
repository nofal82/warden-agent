//go:build wardentest

package primitives

// Attack tests for the Go reviewer's round-6 items 20–23 (issue #109;
// typed-action-catalog §4.2.1, §4.4 P11, §4.6). Written before the
// implementation: they fail to compile until Unit has ConsistsOf and
// BoundBy, and fail until ShowProperties is the 16-property union.
// No key or secret appears here.
//
// §4.2.1 step 2 checks every unit listed in ConsistsOf and BoundBy by its
// canonical name and its template only. The listed units' own aliases are
// not visible from the target's properties without a second
// `systemctl show` call per listed unit, which the spec forbids (one
// union call), so no test expects an alias of a listed unit to be caught.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// --- slog capture (restores the default logger when the test ends) ---

type slogRec struct {
	level slog.Level
	msg   string
	text  string // message and " key=value" attributes
}

type slogCapture struct {
	mu   *sync.Mutex
	recs *[]slogRec
}

func (slogCapture) Enabled(context.Context, slog.Level) bool { return true }
func (h slogCapture) Handle(_ context.Context, r slog.Record) error {
	var sb strings.Builder
	sb.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		fmt.Fprintf(&sb, " %s=%v", a.Key, a.Value.Any())
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	*h.recs = append(*h.recs, slogRec{level: r.Level, msg: r.Message, text: sb.String()})
	return nil
}
func (h slogCapture) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h slogCapture) WithGroup(string) slog.Handler      { return h }

// captureSlog must not be used by parallel tests.
func captureSlog(t *testing.T) func() []slogRec {
	t.Helper()
	var mu sync.Mutex
	var recs []slogRec
	old := slog.Default()
	slog.SetDefault(slog.New(slogCapture{mu: &mu, recs: &recs}))
	t.Cleanup(func() { slog.SetDefault(old) })
	return func() []slogRec {
		mu.Lock()
		defer mu.Unlock()
		return append([]slogRec(nil), recs...)
	}
}

// --- item 21: the 16-property union call ---

func TestShowPropertiesUnion16(t *testing.T) {
	const want = "Id,Names,LoadState,UnitFileState,ActiveState,Type,ConsistsOf,BoundBy,SubState,Result,NRestarts,ExecMainStatus,ExecMainPID,ActiveEnterTimestampMonotonic,CanReload,CPUQuotaPerSecUSec"
	if ShowProperties != want {
		t.Fatalf("ShowProperties = %q, want the §4.2.1 union %q", ShowProperties, want)
	}
}

// old14 is the pre-round-6 reply: the union without ConsistsOf and BoundBy.
func old14() []byte { return show(nil, "ConsistsOf", "BoundBy") }

// TestParseShowRound6: items 21 (listed units, strictness) and 23
// (CPUQuotaPerSecUSec as microseconds; garbage refused).
func TestParseShowRound6(t *testing.T) {
	quota := func(v string) []byte { return show(map[string]string{"CPUQuotaPerSecUSec": v}) }
	cases := []struct {
		name string
		in   []byte
		ok   bool
		chk  func(*testing.T, Unit)
	}{
		{"listed units split on spaces", show(map[string]string{"ConsistsOf": "a.service b.service", "BoundBy": "c.target"}), true, func(t *testing.T, u Unit) {
			if !slices.Equal(u.ConsistsOf, []string{"a.service", "b.service"}) || !slices.Equal(u.BoundBy, []string{"c.target"}) {
				t.Fatalf("ConsistsOf %q BoundBy %q", u.ConsistsOf, u.BoundBy)
			}
		}},
		{"empty values give empty lists", show(nil), true, func(t *testing.T, u Unit) {
			if len(u.ConsistsOf) != 0 || len(u.BoundBy) != 0 {
				t.Fatalf("ConsistsOf %q BoundBy %q", u.ConsistsOf, u.BoundBy)
			}
		}},
		{"duplicate ConsistsOf line", append(show(nil), []byte("ConsistsOf=sshd.service\n")...), false, nil},
		{"missing BoundBy line", show(nil, "BoundBy"), false, nil},
		{"old 14-property output refused", old14(), false, nil},
		{"quota infinity is 0 (no limit)", quota("infinity"), true, func(t *testing.T, u Unit) {
			if u.Status.GetCpuQuotaPerSecUsec() != 0 {
				t.Fatalf("quota %d", u.Status.GetCpuQuotaPerSecUsec())
			}
		}},
		{"quota 200ms", quota("200ms"), true, func(t *testing.T, u Unit) {
			if u.Status.GetCpuQuotaPerSecUsec() != 200_000 {
				t.Fatalf("quota %d, want 200000", u.Status.GetCpuQuotaPerSecUsec())
			}
		}},
		{"quota 1.5s", quota("1.5s"), true, func(t *testing.T, u Unit) {
			if u.Status.GetCpuQuotaPerSecUsec() != 1_500_000 {
				t.Fatalf("quota %d, want 1500000", u.Status.GetCpuQuotaPerSecUsec())
			}
		}},
		{"quota garbage word", quota("abc"), false, nil},
		{"quota negative", quota("-1s"), false, nil},
		{"quota unit outside the set (hours)", quota("1h"), false, nil},
		{"quota empty", quota(""), false, nil},
		{"quota infinity with a suffix", quota("infinityx"), false, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// A refusal only means something if the same reply without the
			// attack parses: the base must be the accepted 16 properties.
			if _, err := ParseShow(show(nil)); err != nil {
				t.Fatalf("the 16-property base reply is refused: %v", err)
			}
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

// --- item 21: protected units among ConsistsOf and BoundBy ---

func listed(u Unit, consistsOf, boundBy string) Unit {
	u.ConsistsOf, u.BoundBy = strings.Fields(consistsOf), strings.Fields(boundBy)
	return u
}

func TestResolveListedUnits(t *testing.T) {
	web := Scope{Categories: catWeb}
	ng := unit("nginx.service", "active", "forking")
	notFound := ng
	notFound.LoadState = "not-found"
	cases := []struct {
		name string
		u    Unit
		sc   Scope
		want Refusal
	}{
		{"protected unit in ConsistsOf", listed(ng, "ssh.service", ""), web, TargetProtected},
		{"protected unit in BoundBy", listed(ng, "", "dbus.service"), web, TargetProtected},
		{"template-only match in ConsistsOf (wg-quick@.service)", listed(ng, "wg-quick@wg0.service", ""), web, TargetProtected},
		{"template-only match in BoundBy (ifup@.service)", listed(ng, "", "ifup@eth0.service"), web, TargetProtected},
		{"base-list name (sshd.service) in BoundBy", listed(ng, "", "sshd.service"), web, TargetProtected},
		{"glob entry (systemd-logind.service) in BoundBy", listed(ng, "", "systemd-logind.service"), web, TargetProtected},
		{"glob instance (user@1000.service) in ConsistsOf", listed(ng, "user@1000.service", ""), web, TargetProtected},
		{"one protected among several", listed(ng, "nginx-helper.service docker.service app.socket", "multi-user.target"), web, TargetProtected},
		{"harmless listed units are allowed", listed(ng, "nginx-helper.service", "multi-user.target nginx.socket"), web, Allowed},
		{"protected listed unit before TARGET_NOT_ALLOWED", listed(ng, "getty@tty1.service", ""), Scope{Categories: catDB}, TargetProtected},
		{"protected listed unit before the ActiveState check", listed(unit("nginx.service", "inactive", "forking"), "", "sshd.service"), web, TargetProtected},
		{"step 1 still first: not loaded", listed(notFound, "sshd.service", ""), web, TargetNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Resolve(c.u, c.sc); got != c.want {
				t.Fatalf("Resolve(%+v, %+v) = %v, want %v", c.u, c.sc, got, c.want)
			}
		})
	}
}

// --- items 20 and 21 at the Run level ---

// TestServiceRestartRefusalCarried: a refused target ends FAILED with no
// primitive_error_code and no typed result; nothing is restarted, and the
// outcome name appears only in one local WARN record (§4.6, OQ40 interim).
func TestServiceRestartRefusalCarried(t *testing.T) {
	cases := []struct {
		name, outcome string
		over          map[string]string
		sc            Scope
	}{
		{"not found: never started", "TARGET_NOT_FOUND", map[string]string{"ActiveState": "inactive"}, Scope{Categories: catWeb}},
		{"protected unit in ConsistsOf", "TARGET_PROTECTED", map[string]string{"ConsistsOf": "nginx-helper.service sshd.service"}, Scope{Categories: catWeb}},
		{"protected template instance in BoundBy", "TARGET_PROTECTED", map[string]string{"BoundBy": "wg-quick@wg0.service"}, Scope{Categories: catWeb}},
		{"not allowed under DATABASE", "TARGET_NOT_ALLOWED", nil, Scope{Categories: catDB}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := captureSlog(t)
			f := &fakeSys{t: t, replies: []reply{{out: Output{Stdout: show(c.over)}}}}
			r := runP11(t, f, "nginx.service", c.sc, 5*time.Second)
			if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED ||
				r.GetErrorCode() != wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_UNSPECIFIED || r.GetResult() != nil {
				t.Fatalf("result %v, want FAILED, no error code, no typed result", r)
			}
			if strings.Contains(r.String(), c.outcome) {
				t.Fatalf("outcome name in the result %v (M2 has no wire field)", r)
			}
			if got := f.got(); len(got) != 1 || !slices.Equal(got[0], showArgs("nginx.service")) {
				t.Fatalf("calls %q, want only the one show", got)
			}
			var warn int
			for _, l := range logs() {
				has := strings.Contains(l.text, c.outcome)
				if has && l.level != slog.LevelWarn {
					t.Fatalf("outcome name in a %v record: %q", l.level, l.text)
				}
				if has && strings.Contains(l.text, "outcome="+c.outcome) {
					warn++
				}
			}
			if warn != 1 {
				t.Fatalf("%d WARN records with outcome=%s, want 1: %v", warn, c.outcome, logs())
			}
		})
	}
}

// --- item 22: the after-status read fails after restart exit 0 ---

// canary marks show output that must never reach a log record.
const canary = "FAKE-CANARY-123"

// TestResolveListedWhitespace: a protected unit after harmless entries,
// separated by tabs and double spaces, is still found once parsed.
func TestResolveListedWhitespace(t *testing.T) {
	u, err := ParseShow(show(map[string]string{"BoundBy": "multi-user.target\tnginx.socket  user@1000.service"}))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(u.BoundBy, []string{"multi-user.target", "nginx.socket", "user@1000.service"}) {
		t.Fatalf("BoundBy %q", u.BoundBy)
	}
	if got := Resolve(u, Scope{Categories: catWeb}); got != TargetProtected {
		t.Fatalf("Resolve = %v, want TARGET_PROTECTED", got)
	}
}

func TestServiceRestartAfterReadFails(t *testing.T) {
	cases := []struct {
		name  string
		after reply
	}{
		{"show not started", reply{err: errors.New("fake systemctl: not started")}},
		{"show exits 1", reply{out: Output{Exit: 1, Stdout: []byte(canary + "\n")}}},
		{"show output unparsable (old 14 properties)", reply{out: Output{Stdout: append(old14(), canary+"\n"...)}}},
		{"show output truncated", reply{out: Output{Stdout: show(nil), Truncated: true}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := captureSlog(t)
			f := &fakeSys{t: t, replies: []reply{{out: Output{Stdout: show(nil)}}, {out: Output{}}, c.after}}
			r := runP11(t, f, "nginx.service", Scope{Categories: catWeb}, 5*time.Second)
			sr := r.GetResult().GetServiceRestart()
			if r.GetStatus() != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED || r.ExitStatus == nil || r.GetExitStatus() != 0 ||
				r.GetErrorCode() != 0 || sr.GetBefore() == nil || sr.GetAfter() != nil {
				t.Fatalf("result %v, want SUCCEEDED, exit 0, before set, after absent", r)
			}
			if got := f.got(); len(got) != 3 || !slices.Equal(got[1], []string{"restart", "--", "nginx.service"}) {
				t.Fatalf("calls %q", got)
			}
			logged := false
			for _, l := range logs() {
				logged = logged || (l.level == slog.LevelWarn && strings.Contains(l.msg, "after"))
			}
			if !logged {
				t.Fatalf("no WARN record mentioning the failed after read: %v", logs())
			}
			// §4.2.1: the show output is never logged.
			for _, l := range logs() {
				if strings.Contains(l.msg+l.text, canary) {
					t.Fatalf("show output reached the log: %v", l)
				}
			}
		})
	}
}

// TestParseShowGolden239: the 16-property output of the executor's exact
// command, captured by hand on Rocky 8 (systemd 239) for sshd.service
// (Nofal, 2026-12-17), one line per property in the order printed. It
// shows that systemd 239 prints an empty list as "BoundBy=" and lists a
// non-service unit in ConsistsOf. sshd.service is protected by its own
// name, so the capture must parse and then be refused.
func TestParseShowGolden239(t *testing.T) {
	out := []byte("Type=notify\nResult=success\nNRestarts=0\nExecMainPID=963\nExecMainStatus=0\nCPUQuotaPerSecUSec=infinity\n" +
		"Id=sshd.service\nNames=sshd.service\nBoundBy=\nConsistsOf=sshd-keygen.target\nLoadState=loaded\nActiveState=active\n" +
		"SubState=running\nUnitFileState=enabled\nActiveEnterTimestampMonotonic=17277483\nCanReload=yes\n")
	u, err := ParseShow(out)
	if err != nil {
		t.Fatalf("ParseShow: %v", err)
	}
	s := u.Status
	if u.ID != "sshd.service" || !slices.Equal(u.Names, []string{"sshd.service"}) || len(u.BoundBy) != 0 ||
		!slices.Equal(u.ConsistsOf, []string{"sshd-keygen.target"}) || u.Type != "notify" ||
		s.GetExecMainPid() != 963 || s.GetActiveEnterTimestampMonotonic() != 17277483 || s.GetCpuQuotaPerSecUsec() != 0 ||
		s.GetSubState() != wardenv1.ServiceSubState_SERVICE_SUB_STATE_RUNNING || !s.GetCanReload() {
		t.Fatalf("parsed %+v / %v", u, s)
	}
	if got := Resolve(u, Scope{Categories: catAll, AdminListed: []string{"sshd.service"}}); got != TargetProtected {
		t.Fatalf("Resolve = %v, want TARGET_PROTECTED", got)
	}
}

// TestSSHRefusedByOwnName: on Ubuntu 24.04 (systemd 255) the real unit is
// ssh.service and sshd.service may not exist, so ssh.service must be
// refused by its own canonical name, with no sshd alias in Names, even
// under ALL and the admin list. It is also refused when listed.
func TestSSHRefusedByOwnName(t *testing.T) {
	sc := Scope{Categories: catAll, AdminListed: []string{"ssh.service"}}
	if got := Resolve(unit("ssh.service", "active", "notify"), sc); got != TargetProtected {
		t.Fatalf("ssh.service alone: Resolve = %v, want TARGET_PROTECTED", got)
	}
	if got := Resolve(listed(unit("nginx.service", "active", "forking"), "", "ssh.service"), Scope{Categories: catWeb}); got != TargetProtected {
		t.Fatalf("ssh.service in BoundBy: Resolve = %v, want TARGET_PROTECTED", got)
	}
}
