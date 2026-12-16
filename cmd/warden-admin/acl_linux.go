package main

import "errors"

// errACL: an R1 log ACL entry cannot be read or set; the install fails
// and never falls back to a group (R1, AC28).
var errACL = errors.New("warden-admin: log ACL")

// R1's M2 directory list and file rule (agent-packaging §10 OQ8).
const (
	logDirPath  = "/var/log/nginx"
	logFileName = "error.log"
)

// checkLogACL is the phase A check of R1's log directory (stub).
func checkLogACL(e env, s *installState) error { return nil }

// grantLogACL sets R1's ACL entries, rolling back on failure (stub).
func grantLogACL(e env, s *installState) error { return nil }
