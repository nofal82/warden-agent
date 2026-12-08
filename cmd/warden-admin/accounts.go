package main

import (
	"errors"
	"fmt"
	"math"
	"path"
	"strconv"
	"strings"
)

// errAccounts: R1, R2 or R3 does not hold.
var errAccounts = errors.New("warden-admin: accounts check failed")

// Account names of R1 and R2.
const (
	agentUser = "warden-agent"
	ipcGroup  = "warden-ipc"
)

// accountFiles are the three local files R3 reads; nothing else (no NSS).
type accountFiles struct {
	Passwd, Group, Shadow []byte
}

// accounts are the numbers the checks found; 1b writes them to
// executor.conf (R17).
type accounts struct {
	AgentUID, AgentGID, IPCGID uint32
}

// homeWritableFunc reports whether home exists and is writable by uid
// with the groups gids. A home that does not exist is not writable.
type homeWritableFunc func(home string, uid uint32, gids []uint32) (bool, error)

type passwdEntry struct {
	name, passwd, home, shell string
	uid, gid                  uint32
}

type groupEntry struct {
	name    string
	gid     uint32
	members []string
}

// checkAccounts applies R1–R3 to the local account files.
func checkAccounts(f accountFiles, homeWritable homeWritableFunc) (accounts, error) {
	users, err := parsePasswd(f.Passwd)
	if err != nil {
		return accounts{}, err
	}
	groups, err := parseGroup(f.Group)
	if err != nil {
		return accounts{}, err
	}
	agent, ok := findUser(users, agentUser)
	if !ok {
		return accounts{}, fmt.Errorf("%w: user %s not in the local /etc/passwd (R1, R3)", errAccounts, agentUser)
	}
	ipc, ok := findGroup(groups, ipcGroup)
	if !ok {
		return accounts{}, fmt.Errorf("%w: group %s not in the local /etc/group (R2, R3)", errAccounts, ipcGroup)
	}
	primary, ok := findGroup(groups, agentUser)
	if !ok || primary.gid != agent.gid {
		return accounts{}, fmt.Errorf("%w: %s's primary group is not %s (R1)", errAccounts, agentUser, agentUser)
	}
	if err := checkUser(agent, f.Shadow, homeWritable, []uint32{agent.gid, ipc.gid}); err != nil {
		return accounts{}, err
	}
	if err := checkMemberships(groups, ipc); err != nil {
		return accounts{}, err
	}
	if err := checkUnique(users, groups, agent, ipc); err != nil {
		return accounts{}, err
	}
	return accounts{AgentUID: agent.uid, AgentGID: agent.gid, IPCGID: ipc.gid}, nil
}

// checkUser is R1 for the agent user itself.
func checkUser(u passwdEntry, shadow []byte, homeWritable homeWritableFunc, gids []uint32) error {
	if u.shell != "/usr/sbin/nologin" && u.shell != "/bin/false" {
		return fmt.Errorf("%w: %s has a login shell (R1)", errAccounts, agentUser)
	}
	// pam_unix uses the passwd field itself whenever it is not "x", so
	// the shadow check below only means something with "x" here.
	if u.passwd != "x" {
		return fmt.Errorf("%w: %s's /etc/passwd password field is not \"x\" (R1)", errAccounts, agentUser)
	}
	pw, ok, err := shadowPassword(shadow, u.name)
	if err != nil {
		return err
	}
	// "!" or "*": no password (R1). "!!" is the locked, never-set
	// password of RHEL's useradd, also no password (recorded in #108).
	if !ok || pw != "!" && pw != "*" && pw != "!!" {
		return fmt.Errorf("%w: %s has a password or no local /etc/shadow entry (R1)", errAccounts, agentUser)
	}
	if !path.IsAbs(u.home) {
		return fmt.Errorf("%w: %s's home is not an absolute path (R1)", errAccounts, agentUser)
	}
	w, err := homeWritable(u.home, u.uid, gids)
	if err != nil {
		return fmt.Errorf("%w: %s's home: %w", errAccounts, agentUser, err)
	}
	if w {
		return fmt.Errorf("%w: %s's home is writable by it (R1)", errAccounts, agentUser)
	}
	return nil
}

// checkMemberships: the agent is in no group other than its own and
// warden-ipc, and warden-ipc's only member is the agent (R1, R2).
func checkMemberships(groups []groupEntry, ipc groupEntry) error {
	for _, g := range groups {
		in := false
		for _, m := range g.members {
			in = in || m == agentUser
		}
		if in && g.name != ipcGroup && g.name != agentUser {
			return fmt.Errorf("%w: %s is a member of another group (R1)", errAccounts, agentUser)
		}
	}
	if len(ipc.members) != 1 || ipc.members[0] != agentUser {
		return fmt.Errorf("%w: %s must have %s as its only member (R2)", errAccounts, ipcGroup, agentUser)
	}
	return nil
}

// checkUnique: no other user has the agent uid or warden-ipc as its
// primary group, and no other group has the agent's or the warden-ipc
// gid (R1, R2, R3; §6: a duplicate id refuses). A group sharing the
// agent's gid (groupadd -o) would be an extra group by number.
func checkUnique(users []passwdEntry, groups []groupEntry, agent passwdEntry, ipc groupEntry) error {
	for _, u := range users {
		if u.name != agentUser && u.uid == agent.uid {
			return fmt.Errorf("%w: another /etc/passwd entry has the %s uid (R3)", errAccounts, agentUser)
		}
		if u.gid == ipc.gid {
			return fmt.Errorf("%w: a user has %s as its primary group (R2)", errAccounts, ipcGroup)
		}
	}
	for _, g := range groups {
		if g.name != ipcGroup && g.gid == ipc.gid {
			return fmt.Errorf("%w: another /etc/group entry has the %s gid (R3)", errAccounts, ipcGroup)
		}
		if g.name != agentUser && g.gid == agent.gid {
			return fmt.Errorf("%w: another /etc/group entry has the %s gid (R1, R3)", errAccounts, agentUser)
		}
	}
	return nil
}

// parsePasswd reads /etc/passwd strictly: seven fields per line. A line
// that does not parse, or a NIS "+"/"-" entry, refuses: R3's checks
// would otherwise miss accounts (fail closed).
func parsePasswd(data []byte) ([]passwdEntry, error) {
	var out []passwdEntry
	for i, line := range nonEmptyLines(data) {
		f := strings.Split(line, ":")
		if len(f) != 7 || badName(f[0]) {
			return nil, fmt.Errorf("%w: /etc/passwd line %d does not parse", errAccounts, i+1)
		}
		uid, ok1 := parseID(f[2])
		gid, ok2 := parseID(f[3])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("%w: /etc/passwd line %d has an invalid id", errAccounts, i+1)
		}
		out = append(out, passwdEntry{name: f[0], passwd: f[1], uid: uid, gid: gid, home: f[5], shell: f[6]})
	}
	return out, nil
}

// parseGroup reads /etc/group strictly: four fields per line.
func parseGroup(data []byte) ([]groupEntry, error) {
	var out []groupEntry
	for i, line := range nonEmptyLines(data) {
		f := strings.Split(line, ":")
		if len(f) != 4 || badName(f[0]) {
			return nil, fmt.Errorf("%w: /etc/group line %d does not parse", errAccounts, i+1)
		}
		gid, ok := parseID(f[2])
		if !ok {
			return nil, fmt.Errorf("%w: /etc/group line %d has an invalid id", errAccounts, i+1)
		}
		g := groupEntry{name: f[0], gid: gid}
		if f[3] != "" {
			g.members = strings.Split(f[3], ",")
		}
		out = append(out, g)
	}
	return out, nil
}

// shadowPassword returns the password field of name's /etc/shadow
// entry. A second entry for name refuses: which one PAM reads would
// depend on the order (fail closed).
func shadowPassword(data []byte, name string) (string, bool, error) {
	pw, n := "", 0
	for i, line := range nonEmptyLines(data) {
		f := strings.Split(line, ":")
		if len(f) != 9 || badName(f[0]) {
			return "", false, fmt.Errorf("%w: /etc/shadow line %d does not parse", errAccounts, i+1)
		}
		if f[0] == name {
			pw, n = f[1], n+1
		}
	}
	if n > 1 {
		return "", false, fmt.Errorf("%w: /etc/shadow has %d entries for %s", errAccounts, n, name)
	}
	return pw, n == 1, nil
}

// nonEmptyLines splits a file into its non-empty lines. A "#" comment
// line refuses through badName, like any other bad line.
func nonEmptyLines(data []byte) []string {
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// badName refuses a name glibc would read differently: NIS "+"/"-"
// entries, "#" comments, and any whitespace or control byte (glibc skips
// leading whitespace, so " warden-agent" is warden-agent to NSS).
func badName(n string) bool {
	if n == "" || n[0] == '+' || n[0] == '-' || n[0] == '#' {
		return true
	}
	for i := 0; i < len(n); i++ {
		if n[i] <= ' ' || n[i] == 0x7f {
			return true
		}
	}
	return false
}

// parseID: a decimal id in 0 … 2^32 − 2; R1 and R2 exclude 0 for the
// Warden accounts, checked by the callers' ranges below.
func parseID(s string) (uint32, bool) {
	if s == "" || len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n > math.MaxUint32-1 {
		return 0, false
	}
	return uint32(n), true
}

func findUser(us []passwdEntry, name string) (passwdEntry, bool) {
	var found passwdEntry
	n := 0
	for _, u := range us {
		if u.name == name {
			found, n = u, n+1
		}
	}
	return found, n == 1 && found.uid != 0
}

func findGroup(gs []groupEntry, name string) (groupEntry, bool) {
	var found groupEntry
	n := 0
	for _, g := range gs {
		if g.name == name {
			found, n = g, n+1
		}
	}
	return found, n == 1 && found.gid != 0
}
