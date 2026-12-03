package agent

import (
	"context"
	"errors"
	"log/slog"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// ReorderHold is REORDER_HOLD (agent-api R31).
const ReorderHold = time.Second

// MaxResultBytes is MAX_RESULT_BYTES (agent-api R35): a re-encoded typed
// result above it is omitted with reason SIZE.
const MaxResultBytes = 32_768

// ScanFunc is the redaction scan of one string of an unsigned executor
// body (redaction R18): true when a marker-replacing detector matches. An
// error that is redact.ErrRulesUnavailable withholds the body with
// REDACTION_RULES_UNAVAILABLE (R42); any other error with REDACTION_ERROR.
type ScanFunc func(ctx context.Context, s string) (matched bool, err error)

// RedactResultFunc is the redaction of a typed result before it is
// re-encoded and forwarded (agent-api R35; issue #80). nil omits every
// typed result with reason REDACTION, so nothing unredacted leaves.
type RedactResultFunc func(ctx context.Context, r *wardenv1.PrimitiveResult) (*wardenv1.PrimitiveResult, error)

// ErrNoReport: the reply is a protocol refusal or failed, so there is
// nothing to put into the outbox (agent-api R28, executor-ipc §4.3).
var ErrNoReport = errors.New("agent: no reply to report")

// BuildReport turns one checked executor reply into the outbox payload of
// agent-api R28: the signed container as the exact bytes received; an
// unsigned body forwarded byte for byte only when the R18 scan finds no
// match (else withheld with its reason); for an envelope result, the typed
// result after CheckDeclared and redact, re-encoded, or omitted with its
// reason (R35; PR #62 review MEDIUM 2). The signed bytes are never
// withheld or touched.
func BuildReport(ctx context.Context, kind agentapiv1.ReplyKind, r ipc.Reply, scan ScanFunc, redact RedactResultFunc) (*agentapiv1.OutboxPayload, error) {
	return nil, errors.New("agent: not implemented")
}

// KindOf maps a request type to the reply kind it is reported as.
func KindOf(t ipc.Type) agentapiv1.ReplyKind {
	return agentapiv1.ReplyKind_REPLY_KIND_UNSPECIFIED
}

// RelayConfig configures a Relay.
type RelayConfig struct {
	// Enqueue puts one payload into the durable outbox. nil until the
	// outbox is open; SetEnqueue sets it later.
	Enqueue  func(*agentapiv1.OutboxPayload) (uint64, error)
	Scan     ScanFunc
	Redact   RedactResultFunc
	Recovery *RecoveryLog
	// Hold is REORDER_HOLD; zero means ReorderHold.
	Hold time.Duration
	Log  *slog.Logger
}

// Relay puts every executor reply into the outbox (agent-api R28),
// restoring result_sequence order per boot_id with the R31 hold, and
// queues a RecoveryReport for each new recovery_id a status shows (R38).
// Replies that arrive before the outbox is open (the STATUS at start) are
// kept in memory and queued, in order, by SetEnqueue.
type Relay struct {
	cfg RelayConfig
}

// NewRelay returns a Relay.
func NewRelay(cfg RelayConfig) *Relay { return &Relay{cfg: cfg} }

// SetEnqueue sets the outbox and queues what arrived before it.
func (r *Relay) SetEnqueue(f func(*agentapiv1.OutboxPayload) (uint64, error)) {}

// OnSent is the ipc.Config.OnSent hook: the request is outstanding from
// this call until the returned function runs.
func (r *Relay) OnSent(t ipc.Type) func(ipc.Reply, error) {
	return func(ipc.Reply, error) {}
}

// Run releases held replies when their hold ends, until ctx is done.
func (r *Relay) Run(ctx context.Context) {}
