package primitives

import (
	"errors"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// ShowProperties is the one union property list of typed-action-catalog
// §4.2.1: the resolver's eight and P3's ten, sixteen in all (trim 4: every
// systemd primitive reads its unit through this single call; round 6
// item 21 added ConsistsOf and BoundBy).
const ShowProperties = "Id,Names,LoadState,UnitFileState,ActiveState,Type,ConsistsOf,BoundBy,SubState,Result,NRestarts,ExecMainStatus,ExecMainPID,ActiveEnterTimestampMonotonic,CanReload,CPUQuotaPerSecUSec"

// Unit is one parsed `systemctl show` reply.
type Unit struct {
	ID, LoadState, UnitFileState, ActiveState, Type string
	Names                                           []string
	ConsistsOf, BoundBy                             []string                      // units a restart of this one also acts on (§4.2.1 step 2)
	Status                                          *wardenv1.ServiceStatusResult // P3's ten properties (§4.8.1)
}

var errShow = errors.New("systemctl show output is not the expected 16 properties")

// ParseShow reads the reply strictly: each of the sixteen properties
// exactly once, nothing else. Unknown state words are UNKNOWN, never text.
func ParseShow(out []byte) (Unit, error) {
	want := strings.Split(ShowProperties, ",")
	kv := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(out), "\n"), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if _, dup := kv[k]; !ok || dup || !slices.Contains(want, k) {
			return Unit{}, errShow
		}
		kv[k] = v
	}
	if len(kv) != len(want) || kv["Id"] == "" {
		return Unit{}, errShow
	}
	st := &wardenv1.ServiceStatusResult{
		LoadState:   wardenv1.UnitLoadState(word(wardenv1.UnitLoadState_value, "UNIT_LOAD_STATE_", kv["LoadState"])),
		ActiveState: wardenv1.UnitActiveState(word(wardenv1.UnitActiveState_value, "UNIT_ACTIVE_STATE_", kv["ActiveState"])),
		SubState:    wardenv1.ServiceSubState(word(wardenv1.ServiceSubState_value, "SERVICE_SUB_STATE_", kv["SubState"])),
		Result:      wardenv1.ServiceRunResult(word(wardenv1.ServiceRunResult_value, "SERVICE_RUN_RESULT_", kv["Result"])),
		CanReload:   kv["CanReload"] == "yes",
	}
	n, err1 := strconv.ParseUint(kv["NRestarts"], 10, 32)
	code, err2 := strconv.ParseInt(kv["ExecMainStatus"], 10, 32)
	pid, err3 := strconv.ParseUint(kv["ExecMainPID"], 10, 32)
	mono, err4 := strconv.ParseUint(kv["ActiveEnterTimestampMonotonic"], 10, 64)
	quota, err5 := timespan(kv["CPUQuotaPerSecUSec"])
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil || (kv["CanReload"] != "yes" && kv["CanReload"] != "no") {
		return Unit{}, errShow
	}
	st.NRestarts, st.ExecMainStatus, st.ExecMainPid = uint32(n), int32(code), uint32(pid) // #nosec G115 -- parsed with bitSize 32
	st.ActiveEnterTimestampMonotonic, st.CpuQuotaPerSecUsec = mono, quota
	return Unit{ID: kv["Id"], LoadState: kv["LoadState"], UnitFileState: kv["UnitFileState"], ActiveState: kv["ActiveState"],
		Type: kv["Type"], Names: strings.Fields(kv["Names"]), ConsistsOf: strings.Fields(kv["ConsistsOf"]),
		BoundBy: strings.Fields(kv["BoundBy"]), Status: st}, nil
}

// word maps a systemd state word ("bad-setting") to its enum value
// (BAD_SETTING), or to UNKNOWN.
func word(values map[string]int32, prefix, w string) int32 {
	if v, ok := values[prefix+strings.ToUpper(strings.ReplaceAll(w, "-", "_"))]; ok && w != "" && w == strings.ToLower(w) && v != 0 {
		return v
	}
	return values[prefix+"UNKNOWN"]
}

var spanUnits = map[string]uint64{"us": 1, "ms": 1000, "s": 1_000_000, "min": 60_000_000}

var spanRE = regexp.MustCompile(`^([0-9]{1,12})(?:\.([0-9]{1,6}))?(us|ms|s|min)$`)

// timespan is a systemd time span in microseconds ("infinity": 0, no
// limit): components such as "1s", "500ms" or "1.500000s", space-separated.
func timespan(s string) (uint64, error) {
	if s == "infinity" {
		return 0, nil
	}
	var total uint64
	parts := strings.Fields(s)
	if len(parts) == 0 || len(parts) > 4 {
		return 0, errShow
	}
	for _, p := range parts {
		m := spanRE.FindStringSubmatch(p)
		if m == nil {
			return 0, errShow
		}
		whole, _ := strconv.ParseUint(m[1], 10, 64)
		frac, _ := strconv.ParseUint((m[2] + "000000")[:6], 10, 64)
		u := spanUnits[m[3]]
		total += whole*u + frac*u/1_000_000
	}
	return total, nil
}

// Refusal is the outcome of the live checks on a unit (§5.1 step 4).
type Refusal uint8

// Live-check outcomes (typed-action-catalog §4.6; carried as FAILED until
// action-envelope OQ40 is answered).
const (
	Allowed Refusal = iota
	TargetNotFound
	TargetProtected
	TargetNotAllowed
)

func (r Refusal) String() string {
	return [...]string{"ALLOWED", "TARGET_NOT_FOUND", "TARGET_PROTECTED", "TARGET_NOT_ALLOWED"}[r]
}

// Resolve is §4.2.1 steps 1–3 with R6 and R6a for an act primitive.
func Resolve(u Unit, sc Scope) Refusal {
	// The canonical Id is matched against the §4.2 pattern again: it is
	// what P11 passes to `systemctl restart`.
	if u.LoadState != "loaded" || strings.HasPrefix(u.UnitFileState, "masked") || !unitRE.MatchString(u.ID) || strings.Contains(u.ID, "..") {
		return TargetNotFound
	}
	// The listed units are checked by their own names and templates: their
	// aliases are not visible without a second call (round 6 item 21).
	names := slices.Concat([]string{u.ID}, u.Names, u.ConsistsOf, u.BoundBy)
	for _, n := range names {
		if Protected(n) || Protected(template(n)) {
			return TargetProtected
		}
	}
	if !qualifies(u.ID, sc) {
		return TargetNotAllowed
	}
	if !slices.Contains([]string{"active", "reloading", "activating", "deactivating", "failed"}, u.ActiveState) {
		return TargetNotFound
	}
	return Allowed
}

// template is a@.service for an instance a@b.service, else "".
func template(n string) string {
	if a, rest, ok := strings.Cut(n, "@"); ok && rest != ".service" && strings.HasSuffix(rest, ".service") {
		return a + "@.service"
	}
	return ""
}

// protectedUnits is the confirmed base list of typed-action-catalog §4.5;
// "*" matches any run of characters, including none.
var protectedUnits = []string{
	"warden-agent.service", "warden-executor.service", "systemd-*.service", "dbus.service", "dbus-broker.service",
	"ssh.service", "sshd.service", "getty@*.service", "serial-getty@*.service", "user@*.service", "polkit.service",
	"auditd.service", "NetworkManager.service", "networking.service", "firewalld.service", "ufw.service",
	"cloud-init*.service", "docker.service", "containerd.service",
	"wg-quick@.service", "openvpn*.service", "ifup@.service", "ifdown@.service", "NetworkManager*.service",
	"nftables.service", "iptables.service", "netfilter-persistent.service",
	"apt-daily*.service", "unattended-upgrades.service", "dnf-automatic*.service", "packagekit.service",
	"rescue.service", "emergency.service",
	"ssh@*.service", "sshd@*.service", "sssd.service", "winbind.service", "nslcd.service",
	"iscsid.service", "multipathd.service", "pacemaker.service", "corosync.service", "keepalived.service",
	"amazon-ssm-agent*.service", "snap.amazon-ssm-agent.*.service", "waagent.service", "walinuxagent.service",
	"google-guest-agent.service", "qemu-guest-agent.service", "tailscaled.service", "teleport*.service",
}

// Protected reports whether a unit name is on the §4.5 base list.
func Protected(name string) bool {
	return name != "" && slices.ContainsFunc(protectedUnits, func(p string) bool {
		ok, err := path.Match(p, name)
		return ok && err == nil
	})
}

// supported is §4.2.3 by category; an entry a@.service matches its
// instances only.
var supported = map[wardenv1.UnitCategory][]string{
	wardenv1.UnitCategory_UNIT_CATEGORY_WEB: {"nginx.service", "apache2.service", "httpd.service"},
	wardenv1.UnitCategory_UNIT_CATEGORY_DATABASE: {"mysql.service", "mysqld.service", "mariadb.service", "mariadb@.service",
		"postgresql.service", "postgresql@.service", "mongod.service"},
}

var pgdgRE = regexp.MustCompile(`^postgresql-[1-9][0-9]\.service$`)

// qualifies is R6a on the canonical Id.
func qualifies(id string, sc Scope) bool {
	has := func(c wardenv1.UnitCategory) bool {
		return slices.Contains(sc.Categories, c) || slices.Contains(sc.Categories, wardenv1.UnitCategory_UNIT_CATEGORY_ALL)
	}
	for _, c := range []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_WEB, wardenv1.UnitCategory_UNIT_CATEGORY_DATABASE} {
		if has(c) && (slices.Contains(supported[c], id) && !strings.HasSuffix(id, "@.service") || slices.Contains(supported[c], template(id))) {
			return true
		}
	}
	if has(wardenv1.UnitCategory_UNIT_CATEGORY_DATABASE) && pgdgRE.MatchString(id) {
		return true
	}
	return has(wardenv1.UnitCategory_UNIT_CATEGORY_ADMIN_LISTED) && !strings.HasSuffix(id, "@.service") && slices.Contains(sc.AdminListed, id)
}
