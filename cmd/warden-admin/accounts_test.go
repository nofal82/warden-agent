package main

// Attack tests for the account checks (agent-packaging R1–R3, AC1, AC1a).
// The account files are synthetic; the password hash is an obvious fake.
// Written before the implementation: they fail against the stub of
// accounts.go.

import (
	"errors"
	"strings"
	"testing"
)

const (
	tAgentUID = 998
	tAgentGID = 998
	tIPCGID   = 997
)

// acctFiles are local account files that satisfy R1–R3.
type acctFiles struct {
	passwd, group, shadow []string
}

func validAcct() acctFiles {
	return acctFiles{
		passwd: []string{
			"root:x:0:0:root:/root:/bin/bash",
			"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
			"mysql:x:112:117:MySQL Server:/nonexistent:/bin/false",
			"warden-agent:x:998:998:Warden agent:/nonexistent:/usr/sbin/nologin",
		},
		group: []string{
			"root:x:0:",
			"adm:x:4:syslog",
			"mysql:x:117:",
			"warden-ipc:x:997:warden-agent",
			"warden-agent:x:998:",
		},
		shadow: []string{
			"root:*:19000:0:99999:7:::",
			"mysql:!:19000::::::",
			"warden-agent:!:19000::::::",
		},
	}
}

func (a acctFiles) files() accountFiles {
	j := func(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }
	return accountFiles{Passwd: j(a.passwd), Group: j(a.group), Shadow: j(a.shadow)}
}

// replace swaps the line starting with prefix, or appends it when prefix
// is empty. An empty line removes the matched line.
func replace(lines []string, prefix, line string) []string {
	out := []string{}
	done := false
	for _, l := range lines {
		if prefix != "" && !done && strings.HasPrefix(l, prefix) {
			done = true
			if line != "" {
				out = append(out, line)
			}
			continue
		}
		out = append(out, l)
	}
	if prefix == "" {
		out = append(out, line)
	}
	return out
}

func notWritable(string, uint32, []uint32) (bool, error) { return false, nil }

func TestCheckAccounts(t *testing.T) {
	t.Parallel()
	agentPW := "warden-agent:"
	ipcGR := "warden-ipc:"
	rows := []struct {
		name     string
		mut      func(*acctFiles)
		writable bool
	}{
		// Case 12 (control) is the row with no mutation.
		{name: "valid"},
		// Case 13 (AC1: missing user; user, group or IPC group only via
		// NSS, that is absent from the local files).
		{name: "missing warden-agent user", mut: func(a *acctFiles) {
			a.passwd = replace(a.passwd, agentPW, "")
			a.shadow = replace(a.shadow, agentPW, "")
		}},
		// Case 14 (AC1): a login shell.
		{name: "login shell", mut: func(a *acctFiles) {
			a.passwd = replace(a.passwd, agentPW, "warden-agent:x:998:998::/nonexistent:/bin/bash")
		}},
		// Case 15 (AC1): an extra group.
		{name: "member of adm", mut: func(a *acctFiles) {
			a.group = replace(a.group, "adm:", "adm:x:4:syslog,warden-agent")
		}},
		// Case 16 (AC1): warden-ipc with a second member.
		{name: "warden-ipc second member", mut: func(a *acctFiles) {
			a.group = replace(a.group, ipcGR, "warden-ipc:x:997:warden-agent,mysql")
		}},
		// Case 17 (AC1, AC1a): another passwd entry with the agent uid.
		{name: "mysql shares the agent uid", mut: func(a *acctFiles) {
			a.passwd = replace(a.passwd, "mysql:", "mysql:x:998:117:MySQL Server:/nonexistent:/bin/false")
		}},
		// Case 18 (AC1a): uid 0.
		{name: "agent uid 0", mut: func(a *acctFiles) {
			a.passwd = replace(a.passwd, agentPW, "warden-agent:x:0:998::/nonexistent:/usr/sbin/nologin")
		}},
		// Case 19 (AC1a): a set password.
		{name: "password set", mut: func(a *acctFiles) {
			a.shadow = replace(a.shadow, agentPW, "warden-agent:$6$FAKE-SALT$FAKE-HASH-123:19000::::::")
		}},
		// Case 20 (AC1a): a writable home.
		{name: "writable home", writable: true},
		// Case 21 (AC1a): another group entry with the warden-ipc gid.
		{name: "second group with the warden-ipc gid", mut: func(a *acctFiles) {
			a.group = replace(a.group, "", "backup:x:997:")
		}},
		// Case 22 (AC1a, R2): a user whose primary group is warden-ipc.
		{name: "primary group warden-ipc", mut: func(a *acctFiles) {
			a.passwd = replace(a.passwd, "daemon:", "daemon:x:1:997:daemon:/usr/sbin:/usr/sbin/nologin")
		}},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			t.Parallel()
			a := validAcct()
			if r.mut != nil {
				r.mut(&a)
			}
			hw := notWritable
			if r.writable {
				hw = func(string, uint32, []uint32) (bool, error) { return true, nil }
			}
			if r.name != "valid" {
				if _, err := checkAccounts(validAcct().files(), notWritable); err != nil {
					t.Fatalf("control: checkAccounts(valid) = %v", err)
				}
			}
			got, err := checkAccounts(a.files(), hw)
			if r.name == "valid" {
				want := accounts{AgentUID: tAgentUID, AgentGID: tAgentGID, IPCGID: tIPCGID}
				if err != nil || got != want {
					t.Fatalf("checkAccounts(valid) = %+v, %v; want %+v", got, err, want)
				}
				return
			}
			if !errors.Is(err, errAccounts) || got != (accounts{}) {
				t.Fatalf("checkAccounts = %+v, %v; want errAccounts", got, err)
			}
		})
	}

	// Case 13 continued: the agent's group or warden-ipc absent from
	// /etc/group (served by a directory service only).
	t.Run("group only via NSS", func(t *testing.T) {
		t.Parallel()
		for _, g := range []string{ipcGR, "warden-agent:"} {
			a := validAcct()
			a.group = replace(a.group, g, "")
			if _, err := checkAccounts(a.files(), notWritable); !errors.Is(err, errAccounts) {
				t.Errorf("%s absent: err = %v, want errAccounts", g, err)
			}
		}
		if _, err := checkAccounts(validAcct().files(), notWritable); err != nil {
			t.Errorf("control refused: %v", err)
		}
	})
}

// RHEL's useradd leaves "!!" (locked, never set) in the password field:
// no password, accepted like "!" and "*" (Nofal, 2026-12-08, #108). A
// "!" in front of a hash is a locked password that exists, refused.
func TestCheckAccountsPasswordField(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		field string
		ok    bool
	}{
		{"!", true}, {"*", true}, {"!!", true},
		{"", false}, {"!!!", false}, {"!$6$FAKE-SALT$FAKE-HASH-123", false}, {"*!", false}, {"x", false},
	} {
		a := validAcct()
		a.shadow = replace(a.shadow, "warden-agent:", "warden-agent:"+c.field+":19000::::::")
		_, err := checkAccounts(a.files(), notWritable)
		if c.ok && err != nil || !c.ok && !errors.Is(err, errAccounts) {
			t.Errorf("password field %q: err = %v, want accepted %v", c.field, err, c.ok)
		}
	}
}

// FuzzCheckAccounts: never panics; a refusal is errAccounts with zero
// values; an acceptance has uids and gids in 1 … 2^32 − 2 and distinct
// agent and IPC groups. The valid seed must be accepted.
func FuzzCheckAccounts(f *testing.F) {
	v := validAcct().files()
	f.Add(v.Passwd, v.Group, v.Shadow)
	for _, mut := range []func(*acctFiles){
		func(a *acctFiles) { a.passwd = replace(a.passwd, "mysql:", "mysql:x:998:117::/:/bin/false") },
		func(a *acctFiles) {
			a.passwd = replace(a.passwd, "warden-agent:", "warden-agent:x:4294967295:998::/x:/bin/false")
		},
		func(a *acctFiles) {
			a.passwd = replace(a.passwd, "warden-agent:", "warden-agent:x:-1:998::/x:/bin/false")
		},
		func(a *acctFiles) {
			a.passwd = replace(a.passwd, "warden-agent:", "warden-agent:x:0998:998::/x:/bin/false")
		},
		func(a *acctFiles) { a.group = replace(a.group, "warden-ipc:", "warden-ipc:x:997:warden-agent,,") },
		func(a *acctFiles) { a.passwd = replace(a.passwd, "", "+::::::") },
		func(a *acctFiles) {
			a.passwd = replace(a.passwd, "warden-agent:", "warden-agent:x:998:998::/x:/usr/sbin/nologin:extra")
		},
	} {
		a := validAcct()
		mut(&a)
		m := a.files()
		f.Add(m.Passwd, m.Group, m.Shadow)
	}
	f.Add([]byte{}, []byte{}, []byte{})

	f.Fuzz(func(t *testing.T, passwd, group, shadow []byte) {
		got, err := checkAccounts(accountFiles{Passwd: passwd, Group: group, Shadow: shadow}, notWritable)
		isValid := string(passwd) == string(v.Passwd) && string(group) == string(v.Group) && string(shadow) == string(v.Shadow)
		if isValid && err != nil {
			t.Fatalf("valid seed refused: %v", err)
		}
		if err != nil {
			if !errors.Is(err, errAccounts) || got != (accounts{}) {
				t.Fatalf("refusal %v with values %+v", err, got)
			}
			return
		}
		const maxID = 1<<32 - 2
		for _, id := range []uint32{got.AgentUID, got.AgentGID, got.IPCGID} {
			if id < 1 || id > maxID {
				t.Fatalf("accepted id %d", id)
			}
		}
		if got.AgentGID == got.IPCGID {
			t.Fatal("accepted the agent's primary group as warden-ipc")
		}
		again, err := checkAccounts(accountFiles{Passwd: passwd, Group: group, Shadow: shadow}, notWritable)
		if err != nil || again != got {
			t.Fatal("checkAccounts is not deterministic")
		}
	})
}

// Cases from the 1a-ii security review (#108): lines glibc reads
// differently, the agent gid shared by another group, the passwd
// password field, a duplicate shadow entry.
func TestCheckAccountsReviewCases(t *testing.T) {
	t.Parallel()
	for name, mut := range map[string]func(*acctFiles){
		"passwd leading space": func(a *acctFiles) {
			a.passwd = append([]string{" warden-agent:x:0:0::/:/bin/sh"}, a.passwd...)
		},
		"passwd leading tab": func(a *acctFiles) {
			a.passwd = append([]string{"\twarden-agent:x:0:0::/:/bin/sh"}, a.passwd...)
		},
		"group leading space": func(a *acctFiles) {
			a.group = append([]string{" warden-agent:x:0:"}, a.group...)
		},
		"shadow leading space": func(a *acctFiles) {
			a.shadow = append([]string{" warden-agent:$6$FAKE-SALT$FAKE-HASH-123:19000::::::"}, a.shadow...)
		},
		"control byte in a name": func(a *acctFiles) { a.group = replace(a.group, "", "ba\x01d:x:500:") },
		"comment line":           func(a *acctFiles) { a.group = replace(a.group, "", "#warden-agent:x:0:") },
		"agent gid shared by docker": func(a *acctFiles) {
			a.group = replace(a.group, "", "docker:x:998:")
		},
		"passwd password empty": func(a *acctFiles) {
			a.passwd = replace(a.passwd, "warden-agent:", "warden-agent::998:998:Warden agent:/nonexistent:/usr/sbin/nologin")
		},
		"passwd password hash": func(a *acctFiles) {
			a.passwd = replace(a.passwd, "warden-agent:", "warden-agent:$6$FAKE-SALT$FAKE-HASH-123:998:998::/nonexistent:/usr/sbin/nologin")
		},
		"duplicate shadow entry": func(a *acctFiles) {
			a.shadow = replace(a.shadow, "", "warden-agent:$6$FAKE-SALT$FAKE-HASH-123:19000::::::")
		},
	} {
		a := validAcct()
		mut(&a)
		if _, err := checkAccounts(a.files(), notWritable); !errors.Is(err, errAccounts) {
			t.Errorf("%s: err = %v, want errAccounts", name, err)
		}
	}
	if _, err := checkAccounts(validAcct().files(), notWritable); err != nil {
		t.Errorf("control refused: %v", err)
	}
}
