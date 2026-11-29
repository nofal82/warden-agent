// Package resultkey holds the executor's own Ed25519 result key
// (executor-ipc R28-R31, §4.8) and signs the three kinds of reply body the
// executor builds itself (R30, R36, §4.4).
//
// The 32-byte seed is written once by the installer; the executor only
// reads it, once at start, after core dumps and ptrace-style reads of its
// memory are switched off. The seed and the private key never leave this
// package: they are not printed, logged, returned or passed to children.
package resultkey
