package ipc

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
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
	IPCWriteTimeout     = 10 * time.Second
	// lateExtra is what LATE_REPLY_LIMIT adds to a client timeout.
	lateExtra = IPCWriteTimeout + 30*time.Second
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
	// ErrLate: the client timeout passed after the request frame was
	// written; the reply is still read and goes to OnSent (agent-api
	// R28a). It also matches ErrUnavailable.
	ErrLate = fmt.Errorf("%w: reply late (agent-api R28a)", ErrUnavailable)
	// ErrStopping: the client was stopped; no new request is sent (R28a 2).
	ErrStopping = errors.New("ipc: stopping: no new request")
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
	// afterWrite runs between the frame write and the cancel hook's stop.
	afterWrite func()
	now        func() time.Time
	sleep      func(ctx context.Context, d time.Duration) error
	timeouts   struct{ connect, status, trust, execute, lateExtra time.Duration }

	// R28a: requests whose frame was written and whose read has not ended.
	stopMu      sync.Mutex
	stopped     bool
	outstanding sync.WaitGroup
}

// LateReplyLimit is LATE_REPLY_LIMIT for a type's client timeout
// (agent-api R28a): the timeout + IPC_WRITE_TIMEOUT + 30 s.
func LateReplyLimit(timeout time.Duration) time.Duration { return timeout + lateExtra }

// Stop makes every new request return ErrStopping (agent-api R28a item 2).
func (c *Client) Stop() {
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	c.stopped = true
}

// Wait blocks until every outstanding read has ended: its reply arrived,
// the executor closed, or LATE_REPLY_LIMIT passed.
func (c *Client) Wait() { c.outstanding.Wait() }

// begin registers a request unless the client is stopped.
func (c *Client) begin() bool {
	c.stopMu.Lock()
	defer c.stopMu.Unlock()
	if c.stopped {
		return false
	}
	c.outstanding.Add(1)
	return true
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
	c.timeouts.trust, c.timeouts.execute, c.timeouts.lateExtra = TrustReplyTimeout, ExecuteReplyTimeout, lateExtra
	return c, nil
}

// Status sends STATUS with an optional 32-byte challenge (R35, R47).
func (c *Client) Status(ctx context.Context, challenge []byte) (Reply, error) {
	if challenge != nil && len(challenge) != ChallengeBytes {
		return Reply{}, fmt.Errorf("%w: challenge of %d bytes", ErrRequest, len(challenge))
	}
	return c.roundTrip(ctx, TypeStatus, challenge, c.timeouts.status, false)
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
	return c.roundTrip(ctx, TypeExecute, signedEnvelope, c.timeouts.execute, false)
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
		if errors.Is(err, ErrStopping) {
			return Reply{}, err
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
	return c.roundTrip(ctx, TypeInstallManifest, doc, c.timeouts.trust, false)
}

// InstallManifestAwait is InstallManifest that, once the client timeout
// passes, keeps waiting for the late reply (up to LATE_REPLY_LIMIT, the
// read's deadline) and returns it, or the read's error: the dispatcher
// must know whether the executor answered before it sends the same
// manifest again (agent-api R24, R28a; signing-and-updates R33).
func (c *Client) InstallManifestAwait(ctx context.Context, doc []byte) (Reply, error) {
	if err := checkLen(doc, MaxManifestBytes); err != nil {
		return Reply{}, err
	}
	return c.roundTrip(ctx, TypeInstallManifest, doc, c.timeouts.trust, true)
}

func checkLen(b []byte, limit int) error {
	if len(b) == 0 || len(b) > limit {
		return fmt.Errorf("%w: %d bytes", ErrRequest, len(b))
	}
	return nil
}

// roundTrip is one connection: R5 checks, one frame out, one reply in
// (R7). The caller waits at most timeout from connect (§7). Once the frame
// is written the request is never abandoned (agent-api R28a): the reply is
// read until it arrives, the executor closes or LATE_REPLY_LIMIT passes,
// even after the caller got ErrLate or its ctx ended, and OnSent hears it.
// With await, the caller waits for that late outcome instead of ErrLate.
func (c *Client) roundTrip(ctx context.Context, t Type, payload []byte, timeout time.Duration, await bool) (Reply, error) {
	if !c.begin() {
		return Reply{}, ErrStopping
	}
	reading := false
	defer func() {
		if !reading {
			c.outstanding.Done()
		}
	}()
	started := time.Now()
	conn, err := c.dial(ctx)
	if err != nil {
		return Reply{}, err
	}
	if err := conn.SetDeadline(started.Add(timeout)); err != nil {
		_ = conn.Close()
		return Reply{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)); close(fired) })
	_, err = conn.Write(frame(t, payload))
	if c.afterWrite != nil {
		c.afterWrite()
	}
	if !stop() {
		<-fired // its deadline is replaced below when the frame was written
	}
	if err != nil {
		_ = conn.Close()
		return Reply{}, fmt.Errorf("%w: write: %w", ErrUnavailable, err)
	}
	// From here the request is outstanding: the executor may have read it
	// (agent-api R31), so the hook hears every outcome.
	if err := conn.SetDeadline(started.Add(timeout + c.timeouts.lateExtra)); err != nil {
		_ = conn.Close()
		return Reply{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	var done func(Reply, error)
	if c.onSent != nil {
		done = c.onSent(t)
	}
	type result struct {
		r   Reply
		err error
	}
	ch := make(chan result, 1)
	reading = true
	go func() {
		defer c.outstanding.Done()
		r, err := c.readReply(conn, t)
		_ = conn.Close()
		if done != nil {
			done(r, err)
		}
		ch <- result{r, err}
	}()
	wait := time.NewTimer(time.Until(started.Add(timeout)))
	defer wait.Stop()
	select {
	case res := <-ch:
		return res.r, res.err
	case <-wait.C:
		if !await {
			return Reply{}, ErrLate
		}
	case <-ctx.Done():
		return Reply{}, ctx.Err()
	}
	select {
	case res := <-ch:
		return res.r, res.err
	case <-ctx.Done():
		return Reply{}, ctx.Err()
	}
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
