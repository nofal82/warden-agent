package main

// agent-packaging §4.7: the shipped units are exactly the spec's tables
// (R4, R10 "every directive listed there, no other directive"), and no
// Warden unit can delay, stop or fail the boot or another service (R31).
// AC3 compares the installed units with these reference files byte for
// byte in the lab; these tests keep the reference files equal to the spec.

import (
	"bufio"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const unitDir = "../../packaging/systemd"

// unit maps "[Section] Key" to its value, read from a systemd unit file.
type unit map[string]string

func readUnit(t *testing.T, name string) unit {
	t.Helper()
	// The names are the fixed list of this file, not input.
	f, err := os.OpenInRoot(unitDir, name)
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	defer func() { _ = f.Close() }()
	u := unit{}
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" || k != strings.TrimSpace(k) {
			t.Fatalf("%s: malformed line %q", name, line)
		}
		key := section + " " + k
		if _, dup := u[key]; dup {
			t.Fatalf("%s: %s set twice", name, key)
		}
		u[key] = v
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return u
}

func diffUnit(t *testing.T, name string, got, want unit) {
	t.Helper()
	if reflect.DeepEqual(got, want) {
		return
	}
	var keys []string
	for k := range got {
		keys = append(keys, k)
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		g, gok := got[k]
		w, wok := want[k]
		switch {
		case !wok:
			t.Errorf("%s: %s=%q is not in the spec table", name, k, g)
		case !gok:
			t.Errorf("%s: %s missing, want %q", name, k, w)
		case g != w:
			t.Errorf("%s: %s=%q, want %q", name, k, g, w)
		}
	}
}

// TestAgentUnitIsSpec: §4.7.1, R4–R9, R31, R32.
func TestAgentUnitIsSpec(t *testing.T) {
	want := unit{
		"[Unit] Description":       "Warden agent",
		"[Unit] After":             "warden-executor.service",
		"[Unit] Wants":             "warden-executor.service",
		"[Unit] RequiresMountsFor": "/var/lib/warden-agent/outbox",

		"[Service] Type":                     "simple",
		"[Service] ExecStart":                "/usr/local/libexec/warden/warden-agent",
		"[Service] User":                     "warden-agent",
		"[Service] Group":                    "warden-agent",
		"[Service] NoNewPrivileges":          "yes",
		"[Service] CapabilityBoundingSet":    "",
		"[Service] AmbientCapabilities":      "",
		"[Service] ProtectSystem":            "strict",
		"[Service] ReadWritePaths":           "/var/lib/warden-agent",
		"[Service] ProtectHome":              "yes",
		"[Service] PrivateTmp":               "yes",
		"[Service] PrivateDevices":           "yes",
		"[Service] ProtectKernelTunables":    "yes",
		"[Service] ProtectKernelModules":     "yes",
		"[Service] ProtectKernelLogs":        "yes",
		"[Service] ProtectControlGroups":     "yes",
		"[Service] ProtectClock":             "yes",
		"[Service] ProtectHostname":          "yes",
		"[Service] RestrictAddressFamilies":  "AF_UNIX AF_INET AF_INET6",
		"[Service] RestrictNamespaces":       "yes",
		"[Service] RestrictRealtime":         "yes",
		"[Service] RestrictSUIDSGID":         "yes",
		"[Service] LockPersonality":          "yes",
		"[Service] MemoryDenyWriteExecute":   "yes",
		"[Service] SystemCallArchitectures":  "native",
		"[Service] SystemCallFilter":         "@system-service",
		"[Service] UMask":                    "0077",
		"[Service] LimitCORE":                "0",
		"[Service] KeyringMode":              "private",
		"[Service] RuntimeDirectory":         "warden-agent",
		"[Service] RuntimeDirectoryMode":     "0700",
		"[Service] RuntimeDirectoryPreserve": "yes",
		"[Service] CPUQuota":                 "10%",
		"[Service] MemoryMax":                "128M",
		"[Service] MemoryLimit":              "128M",
		"[Service] TasksMax":                 "64",
		"[Service] TimeoutStopSec":           "400s",
		"[Service] Restart":                  "on-failure",
		"[Service] RestartSec":               "5s",

		"[Install] WantedBy": "multi-user.target",
	}
	diffUnit(t, "warden-agent.service", readUnit(t, "warden-agent.service"), want)
}

// TestExecutorUnitIsSpec: §4.7.2, R10, R34 (cmd/warden-executor's test
// pins only the security-critical subset; this one is the whole table).
func TestExecutorUnitIsSpec(t *testing.T) {
	want := unit{
		"[Unit] Description": "Warden executor",

		"[Service] Type":                    "simple",
		"[Service] ExecStart":               "/usr/local/libexec/warden/warden-executor",
		"[Service] NoNewPrivileges":         "yes",
		"[Service] CapabilityBoundingSet":   "CAP_CHOWN",
		"[Service] AmbientCapabilities":     "",
		"[Service] PrivateNetwork":          "yes",
		"[Service] RestrictAddressFamilies": "AF_UNIX",
		"[Service] IPAddressDeny":           "any",
		"[Service] ProtectSystem":           "strict",
		"[Service] ReadWritePaths":          "/etc/warden-executor /var/lib/warden-executor",
		"[Service] StateDirectory":          "warden-executor",
		"[Service] StateDirectoryMode":      "0700",
		"[Service] RuntimeDirectory":        "warden-executor",
		"[Service] RuntimeDirectoryMode":    "0750",
		"[Service] ProtectHome":             "yes",
		"[Service] PrivateTmp":              "yes",
		"[Service] PrivateDevices":          "yes",
		"[Service] ProtectKernelTunables":   "yes",
		"[Service] ProtectKernelModules":    "yes",
		"[Service] ProtectKernelLogs":       "yes",
		"[Service] ProtectControlGroups":    "yes",
		"[Service] ProtectClock":            "yes",
		"[Service] ProtectHostname":         "yes",
		"[Service] RestrictNamespaces":      "yes",
		"[Service] RestrictRealtime":        "yes",
		"[Service] RestrictSUIDSGID":        "yes",
		"[Service] LockPersonality":         "yes",
		"[Service] MemoryDenyWriteExecute":  "yes",
		"[Service] SystemCallArchitectures": "native",
		"[Service] SystemCallFilter":        "@system-service",
		"[Service] UMask":                   "0077",
		"[Service] LimitCORE":               "0",
		"[Service] KeyringMode":             "private",
		"[Service] CPUQuota":                "10%",
		"[Service] MemoryMax":               "64M",
		"[Service] MemoryLimit":             "64M",
		"[Service] TasksMax":                "256",
		"[Service] MemorySwapMax":           "0",
		"[Service] KillMode":                "mixed",
		"[Service] TimeoutStopSec":          "330s",
		"[Service] Restart":                 "on-failure",
		"[Service] RestartSec":              "5s",

		"[Install] WantedBy": "multi-user.target",
	}
	diffUnit(t, "warden-executor.service", readUnit(t, "warden-executor.service"), want)
}

// TestOutboxMountUnitIsSpec: §4.7.3, R28, R30a (nofail, the only change
// from the M1 mount unit).
func TestOutboxMountUnitIsSpec(t *testing.T) {
	want := unit{
		"[Unit] Description": "Warden agent outbox filesystem",
		"[Mount] What":       "/var/lib/warden-agent-outbox.img",
		"[Mount] Where":      "/var/lib/warden-agent/outbox",
		"[Mount] Type":       "ext4",
		"[Mount] Options":    "loop,nodev,nosuid,noexec,nofail",
		"[Install] WantedBy": "multi-user.target",
	}
	// systemd requires a mount unit's name to be its escaped Where= path.
	diffUnit(t, `var-lib-warden\x2dagent-outbox.mount`, readUnit(t, `var-lib-warden\x2dagent-outbox.mount`), want)
}

// TestUnitsCannotHarmTheServer: R11 (no socket activation), R31 (no unit
// can delay, stop or fail the boot or another service), R4 (no
// environment or pre-start command), for every shipped unit.
func TestUnitsCannotHarmTheServer(t *testing.T) {
	entries, err := os.ReadDir(unitDir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"var-lib-warden\\x2dagent-outbox.mount", "warden-agent.service", "warden-executor.service"}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if !reflect.DeepEqual(names, want) {
		t.Fatalf("packaging/systemd holds %q, want exactly %q (R11: no .socket unit; §4.3 units)", names, want)
	}
	forbidden := []string{"Before", "Requires", "BindsTo", "PartOf", "Conflicts", "OnFailure", "Requisite", "RequiredBy", "DefaultDependencies", "Environment", "EnvironmentFile", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost"}
	for _, name := range names {
		u := readUnit(t, name)
		for k, v := range u {
			_, directive, _ := strings.Cut(k, " ")
			for _, f := range forbidden {
				if directive == f {
					t.Errorf("%s: %s=%q (R31, R4)", name, k, v)
				}
			}
			if directive == "WantedBy" && v != "multi-user.target" {
				t.Errorf("%s: WantedBy=%q, want multi-user.target only (R31)", name, v)
			}
			if (directive == "After" || directive == "Wants") && !strings.HasPrefix(v, "warden-") {
				t.Errorf("%s: %s=%q names a non-Warden unit (R9, R31)", name, directive, v)
			}
		}
		if u["[Install] WantedBy"] != "multi-user.target" {
			t.Errorf("%s: no WantedBy=multi-user.target", name)
		}
	}
}
