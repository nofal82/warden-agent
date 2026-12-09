// Command warden-admin is the root-only admin tool of agent-packaging.md
// §4.1 (action-envelope R37). In M2 it has one subcommand, install.
//
// This build runs §5.1 phase A only: every check of R18–R21a, R29 and
// R30, in the order of §5.1, and then refuses, because phase B (the
// writes of R22–R27) is issue #108 part 1b. It therefore never writes,
// renames or removes anything, whatever its inputs.
//
// The tool runs no other program, opens no network socket and resolves
// no user or group through NSS (R3, R18; AC2): accounts are read from the
// local files only.
package main
