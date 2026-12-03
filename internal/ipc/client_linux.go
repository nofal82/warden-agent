package ipc

import (
	"context"
	"errors"
	"sync"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Paths of the agent socket (agent-packaging R12, R13).
const (
	SocketDir   = "/run/warden-executor"
	AgentSocket = "agent.sock"
)

// Limits and timeouts (executor-ipc §4.2, §7).
const (
	MaxReplyBytes       = 49_152
	MaxEnvelopeBytes    = 16_384
	MaxManifestBytes    = 32_768
	ChallengeBytes      = 32
	ConnectTimeout      = 2 * time.Second
	StatusReplyTimeout  = 5 * time.Second
	TrustReplyTimeout   = 30 * time.Second
	ExecuteReplyTimeout = 330 * time.Second
	StatusInterval      = 60 * time.Second
	// Executor result signatures and key IDs (§4.4).
	SignatureBytes = 64
	KeyIDBytes     = 32
	// ExecuteReply signed_result body limit (§4.5).
	MaxResultBodyBytes = 1_024
	// Status carrier limit (§4.7).
	MaxStatusBodyBytes = 28_672
	// R47 backoff for EXECUTE re-sends.
	RetryFirst = time.Second
	RetryMax   = 30 * time.Second
)

// Type is a request type of the M2 closed set (R8).
type Type uint8

// The request types the agent sends (R47, AC23).
const (
	TypeStatus          Type = 0x01
	TypeExecute         Type = 0x02
	TypeInstallManifest Type = 0x05
)

// ReplyRefusal is the reply type of an unsigned protocol refusal (§4.3).
const ReplyRefusal = 0xFF

// Errors. Callers test them with errors.Is; every one of them means
// "executor unavailable" for health (R46).
var (
	// ErrUnavailable: the R5 checks, the connection, the timeout, the
	// R15 reply checks or the R5a key comparison failed: no reply.
	ErrUnavailable = errors.New("ipc: executor unavailable")
	// ErrRequest: the request itself is outside §4.2 and is not sent.
	ErrRequest = errors.New("ipc: request outside its limits")
	// ErrNotDelivered: R47, re-sends stopped at expires_at + MAX_SKEW.
	ErrNotDelivered = errors.New("ipc: not delivered: executor unavailable")
)

// Reply is one checked reply. Exactly one of Refusal and the reply fields
// is set. The byte slices are the exact payload bytes received (R38),
// never re-encoded.
type Reply struct {
	// Type is the reply type: the request type + 0x80, or ReplyRefusal.
	Type byte
	// Refusal is the §4.3 code when Type is ReplyRefusal.
	Refusal wardenv1.IpcRefusalCode
	// Signed is the SignedDocument container exactly as received: field 1
	// of StatusReply, TrustInstallReply or ExecuteReply.
	Signed []byte
	// UnsignedBody is field 2 of StatusReply or TrustInstallReply (R31).
	UnsignedBody []byte
	// PrimitiveResult is field 2 of ExecuteReply, unsigned, agent trust.
	PrimitiveResult []byte
}

// Config configures a Client.
type Config struct {
	// Dir and Name locate the agent socket; empty means SocketDir and
	// AgentSocket.
	Dir, Name string
	// BindingKey is the executor result public key from the executor
	// binding file (agent-identity §4.7), or nil when the file is absent.
	// When set, a signed reply with another key_id is no reply (R5a).
	BindingKey []byte
}

// Client sends requests on the agent socket. It is safe for concurrent
// use; at most one EXECUTE is in flight at a time (R47).
type Client struct {
	dir, name string
	keyID     []byte
	execMu    sync.Mutex

	// Seams set only by tests (export_test.go).
	ownerUID uint32
	peerUID  uint32
	onDial   func(path string)
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration) error
	timeouts struct{ connect, status, trust, execute time.Duration }
}

// New returns a Client. A BindingKey that is not 32 bytes is refused.
func New(cfg Config) (*Client, error) {
	return nil, errors.New("ipc: not implemented")
}

// Status sends STATUS with an optional 32-byte challenge (R35, R47).
func (c *Client) Status(ctx context.Context, challenge []byte) (Reply, error) {
	return Reply{}, ErrUnavailable
}

// Execute sends one EXECUTE with the SignedEnvelope bytes unchanged
// (R18) and returns its reply.
func (c *Client) Execute(ctx context.Context, signedEnvelope []byte) (Reply, error) {
	return Reply{}, ErrUnavailable
}

// ExecuteUntil sends EXECUTE and re-sends the same bytes after BUSY,
// THROTTLED, SHUTTING_DOWN, a failed connection or a missing reply, with
// backoff from RetryFirst doubling to RetryMax, until stop (expires_at +
// MAX_SKEW by the agent's clock); then it returns ErrNotDelivered (R47).
func (c *Client) ExecuteUntil(ctx context.Context, signedEnvelope []byte, stop time.Time) (Reply, error) {
	return Reply{}, ErrNotDelivered
}

// InstallManifest sends INSTALL_MANIFEST with the SignedDocument bytes
// unchanged (R19).
func (c *Client) InstallManifest(ctx context.Context, doc []byte) (Reply, error) {
	return Reply{}, ErrUnavailable
}
