// Package truststate is the executor's trust-state file format
// (action-envelope §4.4a, R34a): the strict parser and the encoder that
// refuses to produce a file the parser would refuse.
//
// It has exactly two callers, which must agree byte for byte:
//   - internal/executor, which reads and rewrites the file at run time;
//   - cmd/warden-admin, the installer, which writes the first file
//     (agent-packaging §5.1 phase B step 3; issue #108 part 1b).
//
// It was moved out of internal/executor unchanged (Go reviewer, round 6)
// so the installer can use it without linking the executor. Allowed
// imports: the Go standard library, google.golang.org/protobuf, the
// contract package api/proto/warden/v1 (wardenv1), and
// internal/envelope/wirescan. It never imports internal/executor or any
// package below it, which would pull the executor's primitives and
// os/exec into the installer.
package truststate
