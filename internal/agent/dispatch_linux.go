package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent/advisory"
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

// ErrStopped: the agent is stopping and takes no new delivery (agent-api
// R28a item 2); it is not acknowledged.
var ErrStopped = errors.New("agent: stopping: no new delivery")

// Executor is what the dispatcher needs of the IPC client.
type Executor interface {
	Execute(ctx context.Context, signedEnvelope []byte) (ipc.Reply, error)
	ExecuteUntil(ctx context.Context, signedEnvelope []byte, stop time.Time) (ipc.Reply, error)
	// InstallManifestAwait returns a late reply too, so a manifest is
	// sent again only when the executor did not answer (R24).
	InstallManifestAwait(ctx context.Context, doc []byte) (ipc.Reply, error)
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
	// TrustFull reports that the outbox's trust slice is full (R33 2a).
	TrustFull func() bool
	Now       func() time.Time
	Log       *slog.Logger
}

// trustLimits are the per-kind document limits (signing-and-updates §4.2,
// agent-api §4.2; CONTROLPLANE_CA 16,384).
var trustLimits = map[wardenv1.TrustKind]int{
	wardenv1.TrustKind_TRUST_KIND_KEYSET:          4_096,
	wardenv1.TrustKind_TRUST_KIND_CATALOG:         262_144,
	wardenv1.TrustKind_TRUST_KIND_MANIFEST:        ipc.MaxManifestBytes,
	wardenv1.TrustKind_TRUST_KIND_CONTROLPLANE_CA: 16_384,
}

// doneMemory bounds the envelopes remembered as answered with a signed
// reply (R23 "SHOULD NOT forward again"); a repeat beyond it is safe
// (REPLAYED, action-envelope R22).
const doneMemory = 256

// Dispatcher accepts deliveries from the control plane into bounded
// in-memory queues (agent-api R21, R27) and forwards them to the executor:
// envelopes one at a time with the R47 re-sends (R22, R23), the M2 trust
// document (MANIFEST) with one pending document per kind (R24), and status
// requests with their challenge at most StatusRequestsPerMin per minute,
// never twice, and none while the outbox is full (R25).
type Dispatcher struct {
	cfg DispatchConfig

	mu        sync.Mutex
	envelopes chan []byte
	held      map[[32]byte]struct{} // queued or in flight
	done      map[[32]byte]struct{} // answered with a signed reply
	doneOrder [][32]byte
	manifest  []byte        // the pending manifest (R24: one per kind)
	trustWake chan struct{} // a manifest became pending
	statuses  chan []byte
	acted     []time.Time          // status requests acted on, last minute
	seen      map[string]time.Time // challenge → when acted on
	dropped   atomic.Uint64        // status requests dropped (R25, counted locally)
	sleep     func(ctx context.Context, d time.Duration) error
	runCtx    atomic.Pointer[context.Context] // the ctx of Run; done means stopping
}

// NewDispatcher returns a Dispatcher.
func NewDispatcher(cfg DispatchConfig) *Dispatcher {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Dispatcher{
		cfg: cfg, envelopes: make(chan []byte, EnvelopeQueue), held: map[[32]byte]struct{}{},
		done: map[[32]byte]struct{}{}, trustWake: make(chan struct{}, 1),
		statuses: make(chan []byte, StatusQueue), seen: map[string]time.Time{}, sleep: sleepCtx,
	}
}

// Accept takes one delivery. nil means it is queued (or, for a duplicate
// or an oversize document, fully handled) and may be acknowledged;
// ErrQueueFull means it must not be (R21, R27).
func (d *Dispatcher) Accept(c *agentapiv1.DeliveryContent) error {
	if ctx := d.runCtx.Load(); ctx != nil && (*ctx).Err() != nil {
		return ErrStopped
	}
	switch {
	case c.GetEnvelope() != nil:
		return d.acceptEnvelope(c.GetEnvelope().GetSignedEnvelope())
	case c.GetTrustDocument() != nil:
		return d.acceptTrust(c.GetTrustDocument())
	case c.GetStatusRequest() != nil:
		return d.acceptStatus(c.GetStatusRequest().GetChallenge())
	}
	return fmt.Errorf("%w: no content", ErrQueueFull)
}

func (d *Dispatcher) acceptEnvelope(b []byte) error {
	sum := sha256.Sum256(b)
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.held[sum]; ok {
		return nil // a duplicate of one already held (R21)
	}
	if _, ok := d.done[sum]; ok {
		return nil // already answered with a signed reply (R23)
	}
	if len(d.held) >= EnvelopeQueue {
		return ErrQueueFull
	}
	// R33 item 2: no new envelope is acknowledged while the outbox is
	// full; it stays in the control plane's outbox and expires there.
	if d.cfg.OutboxFull != nil && d.cfg.OutboxFull() {
		return fmt.Errorf("%w: outbox full", ErrQueueFull)
	}
	d.held[sum] = struct{}{}
	d.envelopes <- bytes.Clone(b) // never blocks: at most EnvelopeQueue held
	return nil
}

func (d *Dispatcher) acceptTrust(td *agentapiv1.TrustDocument) error {
	// R33 item 2a: trust documents flow while the outbox is full; only a
	// full trust slice stops their acknowledgement.
	if d.cfg.TrustFull != nil && d.cfg.TrustFull() {
		return fmt.Errorf("%w: trust slice full", ErrQueueFull)
	}
	kind, doc := td.GetKind(), td.GetDocument()
	limit, known := trustLimits[kind]
	if !known {
		// Unreachable: DecodeControl refuses an undeclared or missing kind.
		logger(d.cfg.Log).Warn("agent: trust document of unknown kind not sent", "kind", int32(kind))
		return nil
	}
	if len(doc) == 0 || len(doc) > limit {
		// R24, R36: reported, never dropped silently; acknowledged.
		d.enqueue(&agentapiv1.OutboxPayload{Payload: &agentapiv1.OutboxPayload_TrustDocumentOversize{
			TrustDocumentOversize: &agentapiv1.TrustDocumentOversize{Kind: kind, ReceivedSize: uint32(len(doc))}, //nolint:gosec // ≤ MAX_CONTROL_MESSAGE
		}})
		return nil
	}
	if kind != wardenv1.TrustKind_TRUST_KIND_MANIFEST {
		// M2 sends no other trust document (executor-ipc R8, R47).
		logger(d.cfg.Log).Info("agent: trust document not sent in M2", "kind", kind.String())
		return nil
	}
	d.mu.Lock()
	d.manifest = bytes.Clone(doc) // a newer one replaces the pending one
	d.mu.Unlock()
	select {
	case d.trustWake <- struct{}{}:
	default:
	}
	return nil
}

// acceptStatus applies only the R27 bound; the R25 rules (never the same
// challenge twice, at most StatusRequestsPerMin per minute, none while
// the outbox is full) apply when the agent acts on the request, in
// sendStatus.
func (d *Dispatcher) acceptStatus(challenge []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.statuses) >= StatusQueue {
		return ErrQueueFull
	}
	d.statuses <- bytes.Clone(challenge)
	return nil
}

// sendStatus is R25 for one accepted request: a dropped one is only
// counted locally, so its challenge expires at the control plane.
func (d *Dispatcher) sendStatus(ctx context.Context, challenge []byte) {
	now := d.cfg.Now()
	d.mu.Lock()
	for k, t := range d.seen {
		if now.Sub(t) > ChallengeMemory {
			delete(d.seen, k)
		}
	}
	kept := d.acted[:0]
	for _, t := range d.acted {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	d.acted = kept
	_, twice := d.seen[string(challenge)]
	full := d.cfg.OutboxFull != nil && d.cfg.OutboxFull()
	rate := len(d.acted) >= StatusRequestsPerMin
	if !twice && !full && !rate {
		d.seen[string(challenge)] = now
		d.acted = append(d.acted, now)
	}
	d.mu.Unlock()
	if twice || full || rate {
		d.dropped.Add(1)
		logger(d.cfg.Log).Info("agent: status request dropped", "repeat", twice, "outbox_full", full, "rate", rate)
		return
	}
	d.cfg.Status.Request(ctx, challenge)
}

// Run forwards queued deliveries until ctx is done: one goroutine per
// kind, so an envelope's re-sends never delay a status request.
func (d *Dispatcher) Run(ctx context.Context) {
	d.runCtx.Store(&ctx)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); d.runEnvelopes(ctx) }()
	go func() { defer wg.Done(); d.runTrust(ctx) }()
	go func() { defer wg.Done(); d.runStatus(ctx) }()
	wg.Wait()
}

func (d *Dispatcher) runEnvelopes(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-d.envelopes:
			d.forwardEnvelope(ctx, b)
		}
	}
}

// forwardEnvelope is R23 for one envelope.
func (d *Dispatcher) forwardEnvelope(ctx context.Context, b []byte) {
	sum := sha256.Sum256(b)
	defer func() { d.mu.Lock(); delete(d.held, sum); d.mu.Unlock() }()
	v := advisory.CheckEnvelope(b, d.cfg.ServerID, d.cfg.Now())
	if !v.Forward {
		d.advise(sum, v.Reason, nil)
		return
	}
	var rep ipc.Reply
	var err error
	if v.Stop.IsZero() {
		// The expiry could not be read: one attempt, no re-sends.
		rep, err = d.cfg.Executor.Execute(ctx, b)
	} else {
		rep, err = d.cfg.Executor.ExecuteUntil(ctx, b, v.Stop)
	}
	switch {
	case ctx.Err() != nil:
	case err == nil && rep.Signed != nil:
		d.remember(sum)
	default:
		var last *wardenv1.IpcRefusalCode
		if rep.Type == ipc.ReplyRefusal {
			c := rep.Refusal
			last = &c
		}
		d.advise(sum, agentapiv1.AdvisoryReason_ADVISORY_REASON_NOT_DELIVERED_EXECUTOR_UNAVAILABLE, last)
	}
}

func (d *Dispatcher) advise(sum [32]byte, why agentapiv1.AdvisoryReason, last *wardenv1.IpcRefusalCode) {
	d.enqueue(&agentapiv1.OutboxPayload{Payload: &agentapiv1.OutboxPayload_EnvelopeAdvisory{
		EnvelopeAdvisory: &agentapiv1.EnvelopeAdvisory{EnvelopeSha256: sum[:], Reason: why, LastIpcRefusal: last},
	}})
}

func (d *Dispatcher) remember(sum [32]byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.done[sum]; ok {
		return
	}
	if len(d.doneOrder) >= doneMemory {
		delete(d.done, d.doneOrder[0])
		d.doneOrder = d.doneOrder[1:]
	}
	d.done[sum] = struct{}{}
	d.doneOrder = append(d.doneOrder, sum)
}

// pendBundle makes the bundle manifest pending when its start handoff got
// no answer (signing-and-updates R33: not finished, sent again), unless a
// control-plane manifest is already pending: that one is newer (R24).
func (d *Dispatcher) pendBundle(doc []byte) {
	if len(doc) == 0 {
		return
	}
	d.mu.Lock()
	set := d.manifest == nil
	if set {
		d.manifest = bytes.Clone(doc)
	}
	d.mu.Unlock()
	if set {
		select {
		case d.trustWake <- struct{}{}:
		default:
		}
	}
}

// runTrust forwards the pending manifest, re-sending the same bytes with
// the R47 backoff until the executor answers (R24). Any answer ends the
// re-sends and reaches the relay, accepted or not, a late one included; a
// read that ended without a reply, a failed connection or an IPC protocol
// refusal is no answer (Go reviewer round 7, item 40). Each refusal code
// is logged when it differs from the last one, so a refusal that never
// changes is visible without a line every 30 s.
func (d *Dispatcher) runTrust(ctx context.Context) {
	wait := ipc.RetryFirst
	var logged wardenv1.IpcRefusalCode
	for {
		d.mu.Lock()
		doc := d.manifest
		d.mu.Unlock()
		if doc == nil {
			select {
			case <-ctx.Done():
				return
			case <-d.trustWake:
				wait = ipc.RetryFirst
				continue
			}
		}
		rep, err := d.cfg.Executor.InstallManifestAwait(ctx, doc)
		if ctx.Err() != nil || errors.Is(err, ipc.ErrStopping) {
			return
		}
		if err == nil && rep.Type == ipc.ReplyRefusal && rep.Refusal != logged {
			logged = rep.Refusal
			logger(d.cfg.Log).Warn("agent: manifest refused by the IPC protocol; sent again", "refusal", rep.Refusal.String())
		}
		if err == nil && rep.Type != ipc.ReplyRefusal {
			logged = wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_UNSPECIFIED
			d.mu.Lock()
			if bytes.Equal(d.manifest, doc) {
				d.manifest = nil
			}
			d.mu.Unlock()
			wait = ipc.RetryFirst
			continue
		}
		if d.sleep(ctx, wait) != nil {
			return
		}
		wait = min(2*wait, ipc.RetryMax)
	}
}

func (d *Dispatcher) runStatus(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ch := <-d.statuses:
			d.sendStatus(ctx, ch)
		}
	}
}

func (d *Dispatcher) enqueue(p *agentapiv1.OutboxPayload) {
	if d.cfg.Enqueue == nil {
		return
	}
	if _, err := d.cfg.Enqueue(p); err != nil {
		logger(d.cfg.Log).Error("agent: report not queued", "error", err.Error())
	}
}

func sleepCtx(ctx context.Context, dur time.Duration) error {
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
