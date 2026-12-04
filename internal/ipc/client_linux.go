package ipc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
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
	// OnSent, if not nil, is called once the request frame has been
	// written (the request is outstanding, agent-api R31), and the function
	// it returns receives the outcome: every reply that passed R5, R5a, R6
	// and R15, refusals included, or the error. It must not block.
	OnSent func(t Type) func(Reply, error)
}

// Client sends requests on the agent socket. It is safe for concurrent
// use; at most one EXECUTE is in flight at a time (R47).
type Client struct {
	dir, name string
	keyID     []byte
	onSent    func(t Type) func(Reply, error)
	// execSlot holds the one EXECUTE in flight (R47); a waiter gives up
	// when its context ends.
	execSlot chan struct{}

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
	c := &Client{dir: cfg.Dir, name: cfg.Name, onSent: cfg.OnSent, now: time.Now, sleep: sleepCtx, execSlot: make(chan struct{}, 1)}
	if c.dir == "" {
		c.dir = SocketDir
	}
	if c.name == "" {
		c.name = AgentSocket
	}
	if cfg.BindingKey != nil {
		if len(cfg.BindingKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("ipc: binding key of %d bytes", len(cfg.BindingKey))
		}
		sum := sha256.Sum256(cfg.BindingKey)
		c.keyID = sum[:]
	}
	c.timeouts.connect, c.timeouts.status = ConnectTimeout, StatusReplyTimeout
	c.timeouts.trust, c.timeouts.execute = TrustReplyTimeout, ExecuteReplyTimeout
	return c, nil
}

// Status sends STATUS with an optional 32-byte challenge (R35, R47).
func (c *Client) Status(ctx context.Context, challenge []byte) (Reply, error) {
	if challenge != nil && len(challenge) != ChallengeBytes {
		return Reply{}, fmt.Errorf("%w: challenge of %d bytes", ErrRequest, len(challenge))
	}
	return c.roundTrip(ctx, TypeStatus, challenge, c.timeouts.status)
}

// Execute sends one EXECUTE with the SignedEnvelope bytes unchanged
// (R18) and returns its reply.
func (c *Client) Execute(ctx context.Context, signedEnvelope []byte) (Reply, error) {
	if err := checkLen(signedEnvelope, MaxEnvelopeBytes); err != nil {
		return Reply{}, err
	}
	select {
	case c.execSlot <- struct{}{}:
	case <-ctx.Done():
		return Reply{}, ctx.Err()
	}
	defer func() { <-c.execSlot }()
	return c.roundTrip(ctx, TypeExecute, signedEnvelope, c.timeouts.execute)
}

// ExecuteUntil sends EXECUTE and re-sends the same bytes after BUSY,
// THROTTLED, SHUTTING_DOWN, a failed connection or a missing reply, with
// backoff from RetryFirst doubling to RetryMax, until stop (expires_at +
// MAX_SKEW by the agent's clock); then it returns ErrNotDelivered (R47)
// with the last refusal received, if any, for the advisory report
// (agent-api §4.6 EnvelopeAdvisory.last_ipc_refusal).
// A re-send is safe: the executor's idempotency record decides
// (action-envelope R22).
func (c *Client) ExecuteUntil(ctx context.Context, signedEnvelope []byte, stop time.Time) (Reply, error) {
	if err := checkLen(signedEnvelope, MaxEnvelopeBytes); err != nil {
		return Reply{}, err
	}
	var last Reply
	for wait := RetryFirst; ; wait = min(2*wait, RetryMax) {
		if !c.now().Before(stop) {
			return last, ErrNotDelivered
		}
		r, err := c.Execute(ctx, signedEnvelope)
		if ctx.Err() != nil {
			return Reply{}, ctx.Err()
		}
		if err == nil && !retryable(r) {
			return r, nil
		}
		if err == nil {
			last = r
		}
		// The last wait ends at stop, so "not delivered" is not late.
		if err := c.sleep(ctx, min(wait, stop.Sub(c.now()))); err != nil {
			return Reply{}, err
		}
	}
}

// retryable: the refusals R47 allows a re-send after.
func retryable(r Reply) bool {
	switch r.Refusal {
	case wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY,
		wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED,
		wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN:
		return true
	}
	return false
}

// InstallManifest sends INSTALL_MANIFEST with the SignedDocument bytes
// unchanged (R19).
func (c *Client) InstallManifest(ctx context.Context, doc []byte) (Reply, error) {
	if err := checkLen(doc, MaxManifestBytes); err != nil {
		return Reply{}, err
	}
	return c.roundTrip(ctx, TypeInstallManifest, doc, c.timeouts.trust)
}

func checkLen(b []byte, limit int) error {
	if len(b) == 0 || len(b) > limit {
		return fmt.Errorf("%w: %d bytes", ErrRequest, len(b))
	}
	return nil
}

// roundTrip is one connection: R5 checks, one frame out, one reply in
// (R7), all within timeout from connect (§7).
func (c *Client) roundTrip(ctx context.Context, t Type, payload []byte, timeout time.Duration) (Reply, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return Reply{}, err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return Reply{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if _, err := conn.Write(frame(t, payload)); err != nil {
		return Reply{}, fmt.Errorf("%w: write: %w", ErrUnavailable, err)
	}
	// From here the request is outstanding: the executor may have read it
	// (agent-api R31), so the hook hears every outcome.
	var done func(Reply, error)
	if c.onSent != nil {
		done = c.onSent(t)
	}
	r, err := c.readReply(conn, t)
	if done != nil {
		done(r, err)
	}
	return r, err
}

// readReply reads and checks one reply (R15).
func (c *Client) readReply(conn io.Reader, t Type) (Reply, error) {
	var h [headerLen]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return Reply{}, fmt.Errorf("%w: reply header: %w", ErrUnavailable, err)
	}
	rt, n, err := checkHeader(h, t)
	if err != nil {
		return Reply{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(conn, b); err != nil {
		return Reply{}, fmt.Errorf("%w: reply payload: %w", ErrUnavailable, err)
	}
	r, err := c.decodeReply(t, rt, b)
	if err != nil {
		return Reply{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return r, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
