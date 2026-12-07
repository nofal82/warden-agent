package main

import "errors"

// errAccounts: R1, R2 or R3 does not hold.
var errAccounts = errors.New("warden-admin: accounts check failed")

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

// checkAccounts applies R1–R3 to the local account files.
func checkAccounts(f accountFiles, homeWritable homeWritableFunc) (accounts, error) {
	_, _ = f, homeWritable
	return accounts{}, errAccounts
}
