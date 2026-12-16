// Command warden-admin is the root-only admin tool of agent-packaging.md
// §4.1 (action-envelope R37). In M2 it has one subcommand, install.
//
// install runs §5.1 in two phases. Phase A checks R18–R21a, R29 and R30
// in order and writes nothing. Phase B writes R22–R27 in order, each file
// by temporary name, fsync, no-replace rename and directory fsync,
// through directory descriptors phase A checked and kept, with the
// systemd units last: an installer stopped part-way leaves inert files
// and nothing that starts (R33). Then it removes the enrollment bundle
// and prints the result-key fingerprint and the root steps (R27).
//
// The tool runs no other program, opens no network socket and resolves
// no user or group through NSS (R3, R18; AC2): accounts are read from the
// local files only.
package main
