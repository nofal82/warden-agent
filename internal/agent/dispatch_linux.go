package agent

import (
	"context"
	"errors"
	"log/slog"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// Agent-side delivery bounds (agent-api R25, R27, §7).
const (
	EnvelopeQueue        = 16 // AGENT_ENVELOPE_QUEUE
	StatusQueue          = 8  // AGENT_STATUS_QUEUE
	StatusRequestsPerMin = 6  // AGENT_STATUS_REQUESTS_PER_MIN
	// ChallengeMemory is how long a challenge is remembered so it is never
	// answered twice; the control plane's challenge lives 300 s.
	ChallengeMemory = 24 * time.Hour
)

// ErrQueueFull: a delivery would exceed an R27 bound. It is not
// acknowledged and the stream ends (R21).
var ErrQueueFull = errors.New("agent: delivery queue full")

// Executor is what the dispatcher needs of the IPC client.
type Executor interface {
	Execute(ctx context.Context, signedEnvelope []byte) (ipc.Reply, error)
	ExecuteUntil(ctx context.Context, signedEnvelope []byte, stop time.Time) (ipc.Reply, error)
	InstallManifest(ctx context.Context, doc []byte) (ipc.Reply, error)
}

// StatusRequester sends a STATUS the control plane asked for (ipc.Monitor).
type StatusRequester interface {
	Request(ctx context.Context, challenge []byte) bool
}

// DispatchConfig configures a Dispatcher.
type DispatchConfig struct {
	Executor Executor
	Status   StatusRequester
	// ServerID is this server's UUID for the advisory target-host check.
	ServerID string
	// Enqueue puts an advisory or oversize report into the outbox.
	Enqueue    func(*agentapiv1.OutboxPayload) (uint64, error)
	OutboxFull func() bool
	Now        func() time.Time
	Log        *slog.Logger
}

// Dispatcher accepts deliveries from the control plane into bounded
// in-memory queues (agent-api R21, R27) and forwards them to the executor:
// envelopes one at a time with the R47 re-sends (R22, R23), the M2 trust
// document (MANIFEST) with one pending document per kind (R24), and status
// requests with their challenge at most StatusRequestsPerMin per minute,
// never twice, and none while the outbox is full (R25).
type Dispatcher struct {
	cfg DispatchConfig
}

// NewDispatcher returns a Dispatcher.
func NewDispatcher(cfg DispatchConfig) *Dispatcher { return &Dispatcher{cfg: cfg} }

// Accept takes one delivery. nil means it is queued (or, for a duplicate,
// an oversize document or a dropped status request, fully handled) and
// may be acknowledged; ErrQueueFull means it must not be.
func (d *Dispatcher) Accept(c *agentapiv1.DeliveryContent) error {
	return errors.New("agent: not implemented")
}

// Run forwards queued deliveries until ctx is done.
func (d *Dispatcher) Run(ctx context.Context) {}
