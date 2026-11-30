// Package ipcserver is the executor's side of the agent and admin-tool
// Unix sockets (executor-ipc.md). It binds exactly two pathname sockets,
// checks every peer's uid with SO_PEERCRED before reading a byte, reads one
// size-limited frame, applies the fixed per-socket type table and rate
// limits, and hands the request to a Handler, in the order of R16. It
// opens no other socket and has no network.
package ipcserver
