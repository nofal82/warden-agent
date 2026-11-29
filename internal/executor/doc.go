// Package executor is warden-executor, the only root process of Warden.
//
// It re-verifies every signed action envelope on its own, runs exactly one
// typed primitive and returns a signed result. It has no network: it serves
// two local Unix sockets only (executor-ipc R1, R2). This package holds the
// start-up state: the configuration that names the agent's uid and the
// socket group (agent-packaging R15, R16), the result key (executor-ipc
// R28-R31), the per-boot boot_id (R36a) and the socket directory (R12).
// A part that cannot be loaded is reported in health and the executor
// refuses what depends on it; it never falls back to a default.
package executor
