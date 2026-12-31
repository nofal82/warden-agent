package agent

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	"github.com/nofal82/warden-agent/internal/agent/controlplane"
	"github.com/nofal82/warden-agent/internal/agent/outbox"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/ipc"
	"github.com/nofal82/warden-agent/internal/redact"
)

var (
	// ErrTrustCheckImpossible: no verified keyset from the executor or the
	// cache, so the agent must not connect (signing-and-updates R38).
	ErrTrustCheckImpossible = errors.New("agent: trust check impossible: executor unavailable")
	// ErrNoIdentity: R18a case 4, no valid identity and no token.
	ErrNoIdentity = errors.New("agent: " + identity.HealthNoIdentity)
)

// TrustFunc returns the trusted control-plane CA set at now (agent-identity
// R10d, signing-and-updates R37) from the certificates of
// controlplane-ca.pem.
type TrustFunc func(fileCAs []*x509.Certificate, now time.Time) ([]*x509.Certificate, error)

// KeysetTrust is the release trust check: TrustedControlPlaneCAs with the
// CA entries of the highest-sequence verified keyset from the executor or
// the cache (R35, R36). M1 has neither, so it always returns
// ErrTrustCheckImpossible (R38).
func KeysetTrust(_ []*x509.Certificate, _ time.Time) ([]*x509.Certificate, error) {
	return nil, ErrTrustCheckImpossible
}

// Deps are the steps of Run. DefaultDeps holds the real ones; tests
// replace them.
type Deps struct {
	CheckRules  func() error
	LoadTrust   func() (identity.TrustFiles, error)
	Trust       TrustFunc
	OpenState   func() (*identity.StateDir, error)
	LoadBinding func() (identity.ExecutorBinding, error)
	NewSender   func(trusted []*x509.Certificate, ep identity.Endpoints, now func() time.Time) (identity.EnrollFunc, error)
	Enroll      func(ctx context.Context, d *identity.StateDir, in identity.EnrollInput, send identity.EnrollFunc) (identity.Identity, error)
	Now         func() time.Time
	// InstanceID returns this boot's instance ID (agent-identity R31d).
	InstanceID func() (string, error)
	// OpenOutbox opens the outbox (agent-api R29). ErrNoWatermark from it
	// is answered by CreateOutbox only before the first handshake (this
	// run enrolled, or the token file is still present).
	OpenOutbox func() (controlplane.Outbox, error)
	// CreateOutbox writes the first watermark of an empty outbox.
	CreateOutbox func() error
	// Connect holds the Connect stream until ctx is done.
	Connect func(ctx context.Context, cfg controlplane.StreamConfig) error
	// StartLogs starts log collection (M1 loop) and returns what the
	// stream uploads and reports; nil collects nothing. An error is
	// reported and the agent runs without telemetry: a collection fault
	// never stops signed or structural traffic.
	StartLogs func(ctx context.Context, serverID, instanceID string, log *slog.Logger) (Telemetry, error)
	// Executor sends the STATUS at start (executor-ipc R47), keeps the
	// periodic STATUS and the reply relay running until ctx is done, and
	// returns the link to the executor. bindingKey is the result public key
	// of the executor binding file, nil when the file is absent (R5a);
	// outboxFull is the OUTBOX_FULL condition (agent-api R33). nil means
	// the executor is always reported unavailable and no delivery is taken.
	Executor func(ctx context.Context, bindingKey []byte, outboxFull func() bool, log *slog.Logger) ExecutorLink
	// Log receives local reports; nil discards (Main sets its logger).
	Log *slog.Logger
}

// OutboxDir is the outbox directory: a directory inside the outbox's
// dedicated filesystem, which is mounted at OutboxMount (agent-api R29,
// R33 "Storage"; lab layout until agent-packaging.md exists).
const (
	OutboxMount = "/var/lib/warden-agent/outbox"
	OutboxDir   = OutboxMount + "/queue"
)

// AgentVersion is this binary's version for Hello (agent-api R10).
const AgentVersion = "0.1.0-m1"

// Serve is the whole agent: Run (start-up and enrollment), then the
// instance ID, the outbox and the Connect stream until ctx is done. A new
// outbox gets its first watermark only while no message can have been sent
// with this identity: this run enrolled, or the token file is still there
// (removed only after the first handshake). Otherwise a missing watermark
// stops the agent (R29: message_seq must never restart).
func Serve(ctx context.Context, deps Deps) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // stops the status requests and log collection
	var ob atomic.Pointer[controlplane.Outbox]
	link := startExecutor(ctx, deps, &ob)
	if link.Drain != nil {
		defer link.Drain() // runs before cancel: the stream has ended
	}
	st, err := start(ctx, deps)
	if err != nil {
		return err
	}
	inst, err := deps.InstanceID()
	if err != nil {
		return fmt.Errorf("agent: instance ID: %w", err)
	}
	box, err := openOutbox(deps, st.firstWatermark)
	if err != nil {
		return err
	}
	ob.Store(&box)
	tf, id, d := st.tf, st.id, st.dir
	deliver := link.connect(ctx, box, tf.ServerID, deps)
	var tel Telemetry
	if deps.StartLogs != nil {
		t, err := deps.StartLogs(ctx, tf.ServerID, inst, logger(deps.Log))
		if err != nil {
			logger(deps.Log).Error("agent: log collection not started", "error", err.Error())
		} else {
			tel = t
		}
	}
	cfg := controlplane.StreamConfig{
		Endpoint:   tf.Endpoints.Agent,
		ServerName: tf.Endpoints.ServerName,
		// R37: the trust check runs again before every connection.
		Trust:        func(now time.Time) ([]*x509.Certificate, error) { return deps.Trust(tf.ControlPlaneCAs, now) },
		Identity:     id.TLSCertificate(),
		ServerID:     tf.ServerID,
		InstanceID:   inst,
		AgentVersion: AgentVersion,
		// executor-ipc R46: unavailable unless the last STATUS succeeded.
		ExecutorAvailable: link.available(),
		Deliver:           deliver,
		CAFileSHA256:      caHashes(tf.ControlPlaneCAs),
		Outbox:            box,
		Telemetry:         tel.Source,
		TelemetryStats:    tel.Stats,
		// R41a: every redaction source of the agent, not only log collection.
		RedactDrops: HealthDrops(tel.Drops, link.Drops),
		OnWelcome:   func() { afterHandshake(logger(deps.Log), d, id) },
		OnEnd:       reportEnd(logger(deps.Log)),
		Now:         deps.Now,
	}
	return deps.Connect(ctx, cfg)
}

func openOutbox(deps Deps, firstWatermark bool) (controlplane.Outbox, error) {
	ob, err := deps.OpenOutbox()
	if errors.Is(err, outbox.ErrNoWatermark) && firstWatermark {
		if err := deps.CreateOutbox(); err != nil {
			return nil, fmt.Errorf("agent: create outbox: %w", err)
		}
		ob, err = deps.OpenOutbox()
	}
	if err != nil {
		return nil, fmt.Errorf("agent: outbox: %w", err)
	}
	return ob, nil
}

// ExecutorLink is what the agent holds of the executor: health (R46), the
// client the dispatcher forwards deliveries with, and the relay that puts
// every reply into the outbox (agent-api R28). A zero link reports the
// executor unavailable and takes no delivery.
type ExecutorLink struct {
	Available func() bool
	Client    Executor
	Status    StatusRequester
	Relay     *Relay
	// Drops is the link's part of HealthReport field 10: the typed-result
	// pipeline and the relay's withheld bodies (redaction §4.6a).
	Drops func() []*agentapiv1.RedactDropCount
	// Drain is the stop drain of agent-api R28a item 2: no new request,
	// every outstanding reply read or closed (up to LATE_REPLY_LIMIT), and
	// every reply queued (fsynced) into the outbox. Serve calls it once,
	// after the stream ended.
	Drain func()
	// Pending is the bundle manifest whose start handoff got no answer;
	// the dispatcher sends it again (signing-and-updates R33).
	Pending []byte
}

func (l ExecutorLink) available() func() bool {
	if l.Available == nil {
		return func() bool { return false }
	}
	return l.Available
}

// enqueuer is the outbox's write side (outbox.Outbox.Enqueue).
type enqueuer interface {
	Enqueue(p *agentapiv1.OutboxPayload) (uint64, error)
}

// connect hands the open outbox to the relay (queuing the replies kept
// since start, the start STATUS among them) and starts the dispatcher. It
// returns the stream's Deliver step, or nil when there is no executor
// link or no outbox to write to: then no delivery is acknowledged (R21).
func (l ExecutorLink) connect(ctx context.Context, box controlplane.Outbox, serverID string, deps Deps) func(*agentapiv1.DeliveryContent) error {
	e, ok := box.(enqueuer)
	if !ok || l.Relay == nil || l.Client == nil || l.Status == nil {
		return nil
	}
	l.Relay.SetEnqueue(e.Enqueue)
	d := NewDispatcher(DispatchConfig{
		Executor: l.Client, Status: l.Status, ServerID: serverID, Enqueue: e.Enqueue,
		OutboxFull: func() bool { return box.Stats().Condition == outbox.ConditionFull },
		TrustFull: func() bool {
			t := box.Stats().Trust
			return t.Files >= outbox.TrustReserveFiles || t.Bytes >= outbox.TrustReserveBytes
		},
		Now: deps.Now, Log: logger(deps.Log),
	})
	d.pendBundle(l.Pending)
	go d.Run(ctx)
	return d.Accept
}

// startExecutor reads the executor binding file and starts the STATUS
// requests (executor-ipc R47) before any connection to the control plane.
// A binding file that exists but is invalid leaves the executor reported
// unavailable: the R5a key comparison cannot be made, so no reply is
// trusted for health.
func startExecutor(ctx context.Context, deps Deps, ob *atomic.Pointer[controlplane.Outbox]) ExecutorLink {
	if deps.Executor == nil || deps.LoadBinding == nil {
		return ExecutorLink{}
	}
	var key []byte
	b, err := deps.LoadBinding()
	switch {
	case err == nil:
		key = b.PublicKey[:]
	case errors.Is(err, fs.ErrNotExist):
	default:
		logger(deps.Log).Error("agent: executor binding file unusable; executor reported unavailable", "error", err.Error())
		return ExecutorLink{}
	}
	full := func() bool {
		o := ob.Load()
		return o != nil && (*o).Stats().Condition == outbox.ConditionFull
	}
	return deps.Executor(ctx, key, full, logger(deps.Log))
}

// executorHealth is the production Executor step: the reply relay, an IPC
// client on the agent socket whose every reply goes to the relay, and its
// status Monitor. Typed results go through the R7 redaction (redaction
// R7, agent-api R35); a variant it does not cover is omitted.
func executorHealth(ctx context.Context, key []byte, outboxFull func() bool, log *slog.Logger) ExecutorLink {
	rec, err := OpenRecoveryLog(identity.StateDirPath)
	if err != nil {
		// A repeated recovery hint is harmless (R38); a missed one is not.
		log.Error("agent: recovery record unreadable; every recovery ID is reported", "error", err.Error())
		rec = &RecoveryLog{dir: identity.StateDirPath}
	}
	rd := redact.NewRedactor()
	pipe := redact.New(rd, nil) // no pseudonym key in M2: user names get the R12c marker
	relay := NewRelay(RelayConfig{Scan: rd.Scan, Redact: pipe.RedactResult, Recovery: rec, Log: log})
	go relay.Run(ctx)
	c, err := ipc.New(ipc.Config{BindingKey: key, OnSent: relay.OnSent})
	if err != nil {
		log.Error("agent: executor client", "error", err.Error())
		return ExecutorLink{}
	}
	first := &firstReply{}
	m := ipc.NewMonitor(c, outboxFull, first.on)
	pending := startAndHand(ctx, m.Start, first, c, identity.ReadRootFile, log)
	go m.Run(ctx)
	drain := func() {
		c.Stop()
		c.Wait()
		relay.Flush()
	}
	return ExecutorLink{Available: m.Available, Client: c, Status: m, Relay: relay, Drops: HealthDrops(pipe.Drops, relay.Drops), Drain: drain, Pending: pending}
}

// caHashes is R40: the SHA-256 of each certificate in controlplane-ca.pem,
// at most 2 (agent-identity R10e allows no more).
func caHashes(cas []*x509.Certificate) [][]byte {
	out := make([][]byte, 0, min(len(cas), 2))
	for _, c := range cas[:min(len(cas), 2)] {
		h := sha256.Sum256(c.Raw)
		out = append(out, h[:])
	}
	return out
}

// afterHandshake applies agent-identity R18a after a Welcome: the files the
// handshake made obsolete are removed. A failure is logged, never fatal:
// the files stay and the next Welcome tries again.
func afterHandshake(log *slog.Logger, d *identity.StateDir, id identity.Identity) {
	if d == nil {
		return
	}
	removed, err := d.AfterHandshake(id)
	switch {
	case errors.Is(err, identity.ErrNotCurrentIdentity):
	case err != nil:
		log.Warn("agent: clean-up after the first handshake failed", "error", err.Error())
	case len(removed) > 0:
		log.Info("agent: removed after the first handshake", "files", removed)
	}
}

// DefaultDeps returns the production steps with trust as the trust check.
func DefaultDeps(trust TrustFunc) Deps {
	return Deps{
		CheckRules:  agentapiv1.CheckRules,
		LoadTrust:   identity.LoadTrustFiles,
		Trust:       trust,
		OpenState:   func() (*identity.StateDir, error) { return identity.OpenStateDir(identity.StateDirPath) },
		LoadBinding: identity.LoadExecutorBinding,
		NewSender:   newSender,
		Enroll:      controlplane.RunEnroll,
		Now:         time.Now,
		InstanceID:  func() (string, error) { return LoadInstanceID(RuntimeDir) },
		OpenOutbox: func() (controlplane.Outbox, error) {
			return outbox.Open(OutboxDir, outbox.Options{Logger: slog.New(slog.NewTextHandler(os.Stderr, nil))})
		},
		CreateOutbox: func() error { return outbox.Create(OutboxDir) },
		Connect:      connect,
		StartLogs:    startLogs,
		Executor:     executorHealth,
	}
}

func newSender(trusted []*x509.Certificate, ep identity.Endpoints, now func() time.Time) (identity.EnrollFunc, error) {
	c, err := controlplane.NewEnrollClient(ep.Enroll, trusted, ep.ServerName, now)
	if err != nil {
		return nil, err
	}
	return c.Enroll, nil
}

// Run is the agent start-up: contract rules (agent-api R52c), trust files
// (agent-identity R10e), trust check before any connection (R37, R38),
// start-up state (R18a), and enrollment for case 3. It returns the
// identity the agent now holds. Every failure stops before the next step.
func Run(ctx context.Context, deps Deps) (identity.Identity, error) {
	st, err := start(ctx, deps)
	return st.id, err
}

// started is what start-up hands to Serve.
type started struct {
	id  identity.Identity
	tf  identity.TrustFiles
	dir *identity.StateDir
	// firstWatermark: no message can have been sent with this identity
	// yet, so a missing outbox watermark is a new outbox. True when this
	// run enrolled (R18a case 3), or when identity.pem is valid and the
	// token file is still there (case 1 after a crash between enrollment
	// and the first watermark): AfterHandshake removes the token after
	// the first Welcome, before any delivery.
	firstWatermark bool
}

func start(ctx context.Context, deps Deps) (started, error) {
	if err := deps.CheckRules(); err != nil {
		return started{}, fmt.Errorf("agent: contract rules: %w", err)
	}
	tf, err := deps.LoadTrust()
	if err != nil {
		return started{}, fmt.Errorf("agent: trust files: %w", err)
	}
	// R37: at start, before any connection.
	if _, err := deps.Trust(tf.ControlPlaneCAs, deps.Now()); err != nil {
		return started{}, err
	}
	d, err := deps.OpenState()
	if err != nil {
		return started{}, fmt.Errorf("agent: state directory: %w", err)
	}
	st, err := identity.Decide(d, tf.ServerID, deps.Now())
	if err != nil {
		return started{}, fmt.Errorf("agent: start-up state: %w", err)
	}
	switch st.State {
	case identity.StartUseIdentity:
		return started{id: st.Identity, tf: tf, dir: d, firstWatermark: st.TokenPresent}, nil
	case identity.StartUsePrevious:
		return started{id: st.Identity, tf: tf, dir: d}, nil
	case identity.StartTokenExpired:
		return started{}, identity.ErrTokenExpired
	case identity.StartEnroll:
		id, err := enroll(ctx, deps, d, tf)
		if err != nil {
			return started{}, err
		}
		return started{id: id, tf: tf, dir: d, firstWatermark: true}, nil
	default:
		return started{}, ErrNoIdentity
	}
}

// Main runs Serve and returns the process exit code: 0 when ctx was
// cancelled (a stop signal), 1 on any error, including
// controlplane.ErrEnrollStopped. Errors from identity and controlplane
// never carry a token, a key or a peer message (R20, R45), so they are
// safe to log.
func Main(ctx context.Context, deps Deps, log *slog.Logger) int {
	if deps.Log == nil {
		deps.Log = log
	}
	err := Serve(ctx, deps)
	switch {
	case ctx.Err() != nil && (err == nil || errors.Is(err, ctx.Err())):
		log.Info("agent stopped")
		return 0
	case err == nil:
		log.Error("agent stream ended without a stop signal")
		return 1
	default:
		log.Error("agent stopped on an error", "error", err.Error())
		return 1
	}
}

// connect is the production Connect step: one ConnectClient, run until
// ctx is done.
func connect(ctx context.Context, cfg controlplane.StreamConfig) error {
	c, err := controlplane.NewConnectClient(cfg)
	if err != nil {
		return fmt.Errorf("agent: connect client: %w", err)
	}
	return c.Run(ctx)
}

// reportEnd logs every stream end locally. The error text holds a gRPC
// code and reason name or a local cause, never a payload (R15, R45).
func reportEnd(log *slog.Logger) func(error, time.Duration) {
	return func(err error, up time.Duration) {
		if logUnreachable(log, "connect", err) {
			return
		}
		msg := "none"
		if err != nil {
			msg = err.Error()
		}
		log.Warn("agent: control-plane stream ended", "error", msg, "up", up.Round(time.Second).String())
	}
}

// logUnreachable logs a failed connection attempt (issue #46) and reports
// whether err was one. It runs once per attempt, and attempts are spaced by
// the backoff of agent-api R46, so it cannot flood the log. It logs only
// the configured host:port and the class, never the underlying error,
// which may carry peer-chosen text (agent-api R15, agent-identity R20).
func logUnreachable(log *slog.Logger, call string, err error) bool {
	var de *controlplane.DialError
	if !errors.As(err, &de) {
		return false
	}
	log.Warn("agent: control-plane endpoint unreachable", "call", call, "endpoint", de.Endpoint, "class", string(de.Class))
	return true
}

func logger(l *slog.Logger) *slog.Logger {
	if l == nil {
		return slog.New(slog.DiscardHandler)
	}
	return l
}

func enroll(ctx context.Context, deps Deps, d *identity.StateDir, tf identity.TrustFiles) (identity.Identity, error) {
	b, err := deps.LoadBinding()
	if err != nil {
		return identity.Identity{}, fmt.Errorf("agent: executor binding: %w", err)
	}
	// R37: the trust check runs again before every new connection, so an
	// expired CA stops the retries. A failure here
	// is not a call error, so RunEnroll stops (ErrEnrollStopped).
	send := func(ctx context.Context, req *agentapiv1.EnrollRequest) ([]byte, error) {
		trusted, err := deps.Trust(tf.ControlPlaneCAs, deps.Now())
		if err != nil {
			return nil, err
		}
		s, err := deps.NewSender(trusted, tf.Endpoints, deps.Now)
		if err != nil {
			return nil, fmt.Errorf("agent: enroll client: %w", err)
		}
		der, err := s(ctx, req)
		logUnreachable(logger(deps.Log), "enroll", err)
		return der, err
	}
	in := identity.EnrollInput{ServerID: tf.ServerID, AgentCA: tf.AgentCA, Binding: b}
	id, err := deps.Enroll(ctx, d, in, send)
	if err != nil {
		return identity.Identity{}, fmt.Errorf("agent: enroll: %w", err)
	}
	return id, nil
}
