package agent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent/advisory"
	"github.com/nofal82/warden-agent/internal/ipc"
	"github.com/nofal82/warden-agent/redact"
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
	if r.Type == ipc.ReplyRefusal || (r.Signed == nil && r.UnsignedBody == nil) {
		return nil, ErrNoReport
	}
	rep := &agentapiv1.SignedReplyReport{Kind: kind}
	switch {
	case r.Signed != nil:
		rep.Signed = bytes.Clone(r.Signed)
	case kind == agentapiv1.ReplyKind_REPLY_KIND_ENVELOPE_RESULT:
		return nil, ErrNoReport // an ExecuteReply is always signed (executor-ipc §4.5)
	default:
		if why := withhold(ctx, kind, r.UnsignedBody, scan); why != agentapiv1.WithheldReason_WITHHELD_REASON_UNSPECIFIED {
			rep.UnsignedBodyWithheld = why
		} else {
			rep.UnsignedBody = bytes.Clone(r.UnsignedBody)
		}
	}
	if kind == agentapiv1.ReplyKind_REPLY_KIND_ENVELOPE_RESULT && r.PrimitiveResult != nil {
		res, why := typedResult(ctx, r.PrimitiveResult, redact)
		if why != agentapiv1.OmitReason_OMIT_REASON_UNSPECIFIED {
			rep.PrimitiveResultOmitted, rep.PrimitiveResultOmittedReason = true, why
		} else {
			rep.PrimitiveResult = res
		}
	}
	p := &agentapiv1.OutboxPayload{Payload: &agentapiv1.OutboxPayload_SignedReply{SignedReply: rep}}
	// The whole stored message must fit the outbox limit, or the signed
	// reply itself would be refused: the typed result gives way (R35 SIZE).
	if rep.PrimitiveResult != nil && proto.Size(&agentapiv1.OutboxMessage{MessageSeq: math.MaxUint64, Payload: p}) > maxStoredMessage {
		rep.PrimitiveResult = nil
		rep.PrimitiveResultOmitted, rep.PrimitiveResultOmittedReason = true, agentapiv1.OmitReason_OMIT_REASON_SIZE
	}
	return p, nil
}

// maxStoredMessage is MAX_INBOX_MESSAGE, the OutboxMessage limit of
// agent-api §4.2 (the outbox refuses anything larger).
const maxStoredMessage = 65_536

// withhold is redaction R18: the reason to withhold an unsigned body, or
// UNSPECIFIED to forward it byte for byte.
func withhold(ctx context.Context, kind agentapiv1.ReplyKind, body []byte, scan ScanFunc) agentapiv1.WithheldReason {
	var m proto.Message = &wardenv1.ExecutorStatusBody{}
	if kind == agentapiv1.ReplyKind_REPLY_KIND_TRUST_RESULT {
		m = &wardenv1.TrustInstallResultBody{}
	}
	if scan == nil {
		return agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_RULES_UNAVAILABLE
	}
	if agentapiv1.StrictUnmarshal(body, m) != nil {
		return agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_ERROR
	}
	var why agentapiv1.WithheldReason
	eachString(m.ProtoReflect(), func(s string) bool {
		matched, err := scan(ctx, s)
		switch {
		case errors.Is(err, redact.ErrRulesUnavailable):
			why = agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_RULES_UNAVAILABLE
		case err != nil:
			why = agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_ERROR
		case matched:
			why = agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_MATCH
		}
		return why == agentapiv1.WithheldReason_WITHHELD_REASON_UNSPECIFIED
	})
	return why
}

// eachString calls f on every string value of m, nested messages
// included, until f returns false. It scans at least every field R18
// lists, so a field added later is never left unscanned.
func eachString(m protoreflect.Message, f func(string) bool) bool {
	ok := true
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len() && ok; i++ {
				ok = oneString(fd, l.Get(i), f)
			}
		case fd.IsMap():
			v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				ok = (fd.MapKey().Kind() != protoreflect.StringKind || f(k.String())) && oneString(fd.MapValue(), mv, f)
				return ok
			})
		default:
			ok = oneString(fd, v, f)
		}
		return ok
	})
	return ok
}

func oneString(fd protoreflect.FieldDescriptor, v protoreflect.Value, f func(string) bool) bool {
	switch fd.Kind() {
	case protoreflect.StringKind:
		return f(v.String())
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return eachString(v.Message(), f)
	}
	return true
}

// typedResult is agent-api R35 with the PR #62 review MEDIUM 2 rule: a
// result that fails the declared-values check, cannot be redacted or is
// too large after re-encoding is omitted with its reason; the signed
// result travels either way.
func typedResult(ctx context.Context, raw []byte, redactFn RedactResultFunc) (*wardenv1.PrimitiveResult, agentapiv1.OmitReason) {
	var pr wardenv1.PrimitiveResult
	if agentapiv1.StrictUnmarshal(raw, &pr) != nil || agentapiv1.CheckDeclared(&pr) != nil || redactFn == nil {
		return nil, agentapiv1.OmitReason_OMIT_REASON_REDACTION
	}
	out, err := redactFn(ctx, &pr)
	if err != nil || out == nil {
		return nil, agentapiv1.OmitReason_OMIT_REASON_REDACTION
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(out)
	if err != nil {
		return nil, agentapiv1.OmitReason_OMIT_REASON_REDACTION
	}
	if len(b) > MaxResultBytes {
		return nil, agentapiv1.OmitReason_OMIT_REASON_SIZE
	}
	// The redacted result is checked again, so nothing the outbox would
	// refuse can cost the signed reply (MEDIUM 2).
	if agentapiv1.CheckDeclared(out) != nil {
		return nil, agentapiv1.OmitReason_OMIT_REASON_REDACTION
	}
	return out, agentapiv1.OmitReason_OMIT_REASON_UNSPECIFIED
}

// KindOf maps a request type to the reply kind it is reported as.
func KindOf(t ipc.Type) agentapiv1.ReplyKind {
	switch t {
	case ipc.TypeStatus:
		return agentapiv1.ReplyKind_REPLY_KIND_STATUS
	case ipc.TypeExecute:
		return agentapiv1.ReplyKind_REPLY_KIND_ENVELOPE_RESULT
	case ipc.TypeInstallManifest:
		return agentapiv1.ReplyKind_REPLY_KIND_TRUST_RESULT
	}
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
	mu  sync.Mutex
	// next numbers requests in send order; outstanding holds the numbers
	// of requests sent and not yet answered (R31 "sent earlier").
	next        uint64
	outstanding map[uint64]struct{}
	last        map[string]uint64 // boot_id → last result_sequence queued
	held        []held
	early       []*agentapiv1.OutboxPayload // before the outbox is open
	now         func() time.Time
	counts      struct {
		withheld, withheldError, rulesUnavailable, resultOmitted, notQueued atomic.Uint64
		resultUncounted                                                     atomic.Uint64
	}
}

// MaxEarlyReplies bounds the replies kept before the outbox opens: the
// outbox reserve's file count (agent-api R33 item 3).
const MaxEarlyReplies = 64

type held struct {
	id       uint64
	boot     string
	seq      uint64
	payload  *agentapiv1.OutboxPayload
	recovery []byte // recovery ID to report after the status, if any
	until    time.Time
}

// NewRelay returns a Relay.
func NewRelay(cfg RelayConfig) *Relay {
	if cfg.Hold <= 0 {
		cfg.Hold = ReorderHold
	}
	return &Relay{cfg: cfg, outstanding: map[uint64]struct{}{}, last: map[string]uint64{}, now: time.Now}
}

// SetEnqueue sets the outbox and queues, in order, what arrived before it.
func (r *Relay) SetEnqueue(f func(*agentapiv1.OutboxPayload) (uint64, error)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfg.Enqueue = f
	early := r.early
	r.early = nil
	for _, p := range early {
		r.put(p)
	}
}

// OnSent is the ipc.Config.OnSent hook.
func (r *Relay) OnSent(t ipc.Type) func(ipc.Reply, error) {
	r.mu.Lock()
	r.next++
	id := r.next
	r.outstanding[id] = struct{}{}
	r.mu.Unlock()
	kind := KindOf(t)
	return func(rep ipc.Reply, err error) {
		var p *agentapiv1.OutboxPayload
		// counted: the redaction pipeline itself counted a drop for this
		// reply's typed result (it refused it), so the relay does not.
		var counted bool
		redactFn := r.cfg.Redact
		if redactFn != nil {
			redactFn = func(ctx context.Context, pr *wardenv1.PrimitiveResult) (*wardenv1.PrimitiveResult, error) {
				out, err := r.cfg.Redact(ctx, pr)
				counted = err != nil
				return out, err
			}
		}
		if err == nil {
			p, err = BuildReport(context.Background(), kind, rep, r.cfg.Scan, redactFn)
		}
		if err == nil {
			r.count(p, counted)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.outstanding, id)
		if err == nil {
			r.arrive(id, kind, rep, p)
		}
		r.release()
	}
}

// arrive applies R31 to one reply: queued at once when it follows the
// last one queued for its boot, when its body cannot be decoded, or when
// no earlier request is outstanding; otherwise held at most Hold.
func (r *Relay) arrive(id uint64, kind agentapiv1.ReplyKind, rep ipc.Reply, p *agentapiv1.OutboxPayload) {
	boot, seq, rec, ok := order(kind, rep)
	if !ok {
		r.queue(p, rec)
		return
	}
	r.held = append(r.held, held{id: id, boot: boot, seq: seq, payload: p, recovery: rec, until: r.now().Add(r.cfg.Hold)})
}

// order reads the R31 ordering fields and, for a status, the R38 hint.
func order(kind agentapiv1.ReplyKind, rep ipc.Reply) (boot string, seq uint64, recovery []byte, ok bool) {
	body := rep.UnsignedBody
	if rep.Signed != nil {
		if body, ok = advisory.SignedBody(rep.Signed); !ok {
			return "", 0, nil, false
		}
	}
	if kind == agentapiv1.ReplyKind_REPLY_KIND_STATUS {
		h, ok := advisory.DecodeStatus(body)
		if !ok {
			return "", 0, nil, false
		}
		if h.RecoveryPending && len(h.RecoveryID) == RecoveryIDBytes {
			recovery = h.RecoveryID
		}
		return string(h.BootID), h.ResultSequence, recovery, true
	}
	b, s, ok := advisory.DecodeOrder(kind, body)
	return string(b), s, nil, ok
}

// release queues every held reply that may go: it follows the last one
// queued for its boot, no request sent before it is outstanding, or its
// hold is over. Held replies of one boot go in ascending sequence.
func (r *Relay) release() {
	sort.SliceStable(r.held, func(i, j int) bool {
		if r.held[i].boot != r.held[j].boot {
			return r.held[i].boot < r.held[j].boot
		}
		return r.held[i].seq < r.held[j].seq
	})
	now := r.now()
	for moved := true; moved; {
		moved = false
		for i, h := range r.held {
			last, known := r.last[h.boot]
			if (known && h.seq == last+1) || !r.earlierOutstanding(h.id) || !now.Before(h.until) {
				// Held replies of one boot leave in ascending sequence: the
				// lowest held one of this boot goes first (sorted above).
				j := i
				for j > 0 && r.held[j-1].boot == h.boot {
					j--
				}
				g := r.held[j]
				r.held = append(r.held[:j], r.held[j+1:]...)
				if !known || g.seq > last {
					r.last[g.boot] = g.seq
				}
				r.queue(g.payload, g.recovery)
				moved = true
				break
			}
		}
	}
}

func (r *Relay) earlierOutstanding(id uint64) bool {
	for o := range r.outstanding {
		if o < id {
			return true
		}
	}
	return false
}

// queue puts p into the outbox, then one RecoveryReport for a new
// recovery ID (R38).
func (r *Relay) queue(p *agentapiv1.OutboxPayload, recovery []byte) {
	r.put(p)
	if recovery == nil || r.cfg.Recovery == nil {
		return
	}
	fresh, err := r.cfg.Recovery.Report(recovery)
	if err != nil {
		logger(r.cfg.Log).Error("agent: recovery ID record", "error", err.Error())
	}
	if fresh {
		r.put(&agentapiv1.OutboxPayload{Payload: &agentapiv1.OutboxPayload_RecoveryReport{
			RecoveryReport: &agentapiv1.RecoveryReport{RecoveryId: bytes.Clone(recovery)},
		}})
	}
}

func (r *Relay) put(p *agentapiv1.OutboxPayload) {
	if r.cfg.Enqueue == nil {
		// Before the outbox opens only the agent's own STATUS requests
		// answer (no stream, no delivery); the oldest is dropped past the
		// cap, a gap the control plane sees (R28a "lost").
		if len(r.early) >= MaxEarlyReplies {
			r.early = r.early[1:]
			r.counts.notQueued.Add(1)
		}
		r.early = append(r.early, p)
		return
	}
	if _, err := r.cfg.Enqueue(p); err != nil {
		r.counts.notQueued.Add(1)
		logger(r.cfg.Log).Error("agent: executor reply not queued", "error", err.Error())
	}
}

// count records what BuildReport withheld or omitted (redaction R41). A
// typed result omitted for REDACTION that the pipeline did not count (it
// did not decode, failed its declaration check before or after
// redaction, or no redaction is configured) is counted here, so every
// such omission reaches redact_drops once (§4.6a).
func (r *Relay) count(p *agentapiv1.OutboxPayload, counted bool) {
	sr := p.GetSignedReply()
	switch sr.GetUnsignedBodyWithheld() {
	case agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_MATCH:
		r.counts.withheld.Add(1)
	case agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_ERROR:
		r.counts.withheldError.Add(1)
	case agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_RULES_UNAVAILABLE:
		r.counts.rulesUnavailable.Add(1)
	}
	if sr.GetPrimitiveResultOmitted() {
		r.counts.resultOmitted.Add(1)
		if sr.GetPrimitiveResultOmittedReason() == agentapiv1.OmitReason_OMIT_REASON_REDACTION && !counted {
			r.counts.resultUncounted.Add(1)
		}
	}
}

// RelayCounts are the relay's counters since start (redaction R41;
// agent-api R28): never any content.
type RelayCounts struct {
	Withheld, WithheldError, RulesUnavailable, ResultOmitted, NotQueued uint64
	// ResultUncounted: typed results omitted for REDACTION that the
	// redaction pipeline did not count (reported as T_TEXT).
	ResultUncounted uint64
}

// Counts returns the counters.
func (r *Relay) Counts() RelayCounts {
	return RelayCounts{
		Withheld: r.counts.withheld.Load(), WithheldError: r.counts.withheldError.Load(),
		RulesUnavailable: r.counts.rulesUnavailable.Load(), ResultOmitted: r.counts.resultOmitted.Load(),
		NotQueued: r.counts.notQueued.Load(), ResultUncounted: r.counts.resultUncounted.Load(),
	}
}

// Flush queues every held reply now, in boot and sequence order, without
// waiting for its hold: the stop drain of agent-api R28a item 2.
func (r *Relay) Flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.held {
		r.held[i].until = time.Time{}
	}
	r.release()
}

// Run releases held replies when their hold ends, until ctx is done.
func (r *Relay) Run(ctx context.Context) {
	t := time.NewTicker(max(r.cfg.Hold/10, time.Millisecond))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.mu.Lock()
			r.release()
			r.mu.Unlock()
		}
	}
}
