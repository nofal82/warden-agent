// Command warden-admin is the root-only admin tool of agent-packaging.md
// §4.1 (action-envelope R37). In M2 it has one subcommand, install.
//
// This build holds the trust chain of §5.1 phase A step 3 (issue #108
// part 1a-i): the §4.6 arguments, each bundle file read exactly once
// (R21a) and R21 steps 1–6. The local checks and the install command
// itself are part 1a-ii; the writes of R22–R27 are part 1b. Nothing here
// writes, renames or removes anything.
//
// The tool runs no other program, opens no network socket and resolves
// no user or group through NSS (R3, R18; AC2): accounts are read from the
// local files only.
package main
