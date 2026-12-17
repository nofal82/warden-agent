// Package agent is the start-up sequence of cmd/warden-agent: check the
// contract rules, load the trust files, decide which control-plane CAs to
// trust, pick the R18a start-up state and enroll when the state says so.
//
// Which CAs are trusted is a TrustFunc the binary passes in. The release
// binary passes KeysetTrust: in M1 there is no executor and no keyset
// cache, so it always refuses with "trust check impossible: executor
// unavailable" and the agent makes no connection (signing-and-updates
// R38). The M1 lab fallback of decision 0013 was deleted at its M2 sunset
// (#108); cmd/warden-agent/nolab_test.go proves it stays gone.
//
// After start-up, Serve holds the Connect stream and starts the M1 log
// collection (StartLogs): the fixed rule set of package logs, the
// redaction pipeline of internal/redact, and the in-memory telemetry
// buffer, uploaded with UploadTelemetry on the stream's connection.
package agent
