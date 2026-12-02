//go:build wardentest

package executor

// Fixture for the EXECUTE tests (issue #77; action-envelope §4.4, §4.5
// checks 1–28; executor-ipc R20, R26, R32, R33, R36a, R37, §4.5, §4.6.1).
// It extends trustFix with the installer's store, a fake clock and fake
// primitives registered before the Service is built. Every key is
// generated at runtime (newEd); nothing here is a real secret.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/executor/primitives"
)

const (
	litEnvelope = "warden/v1/action-envelope\x00"
	litResult   = "warden/v1/executor-result\x00"

	decisionID = "3c4d5e6f-7a8b-4c9d-ae0f-1a2b3c4d5e6f" // UUID v4

	clsRead = wardenv1.PrimitiveClass_PRIMITIVE_CLASS_READ
	clsAct  = wardenv1.PrimitiveClass_PRIMITIVE_CLASS_ACT

	outRejected = wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_REJECTED
	outExecuted = wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_EXECUTED

	psSucceeded = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED
	psNoChange  = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_NO_CHANGE
	psFailed    = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED
	psTimedOut  = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_TIMED_OUT

	ecIO      = wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_IO_ERROR
	ecPartial = wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_PARTIAL

	stStarted   = wardenv1.StoredState_STORED_STATE_STARTED
	stSucceeded = wardenv1.StoredState_STORED_STATE_SUCCEEDED
	stFailed    = wardenv1.StoredState_STORED_STATE_FAILED

	lvL0 = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L0
	lvL1 = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L1
	lvL2 = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2
	lvL3 = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L3
)

type rcode = wardenv1.EnvelopeRejectionCode

const (
	rcOversized     = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_OVERSIZED
	rcMalformed     = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_MALFORMED
	rcUnknownKey    = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_UNKNOWN_KEY
	rcBadSignature  = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_BAD_SIGNATURE
	rcBodyInvalid   = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_BODY_INVALID
	rcFormat        = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_UNSUPPORTED_FORMAT_VERSION
	rcNotYetValid   = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_NOT_YET_VALID
	rcExpired       = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_EXPIRED
	rcWrongHost     = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_WRONG_HOST
	rcManifest      = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_MANIFEST_REQUIRED
	rcBeforeRecov   = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_CREATED_BEFORE_RECOVERY
	rcUnknownPB     = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_UNKNOWN_PLAYBOOK
	rcNotEnabled    = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_NOT_ENABLED
	rcVersion       = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_VERSION_MISMATCH
	rcDigest        = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_DIGEST_MISMATCH
	rcStep          = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STEP_NOT_IN_PLAYBOOK
	rcPrimNotInStep = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PRIMITIVE_NOT_IN_STEP
	rcParams        = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PARAMETERS_INVALID
	rcPolicy        = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_POLICY_DECISION_INVALID
	rcStoreUnavail  = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_UNAVAILABLE
	rcRollback      = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_CLOCK_ROLLBACK
	rcReplayed      = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_REPLAYED
	rcKeyReused     = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_IDEMPOTENCY_KEY_REUSED
	rcFrozen        = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_PLAYBOOK_FROZEN
	rcRateLimited   = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_RATE_LIMITED
	rcStoreFull     = wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_STORE_FULL
)

// installerWatermark is the INITIAL watermark the installer writes.
var installerWatermark = []byte{0x08, 0x01, 0x10, 0x01}

// --- fake primitive ---

type fakePrim struct {
	class wardenv1.PrimitiveClass
	mu    sync.Mutex
	res   *wardenv1.PrimitiveResult
	verr  error
	runs  atomic.Int32
	scope primitives.Scope // the Scope of the last Run (R6a)
}

func newFake(c wardenv1.PrimitiveClass) *fakePrim {
	f := &fakePrim{class: c}
	f.set(psSucceeded, 0, true)
	return f
}

func (f *fakePrim) Class() wardenv1.PrimitiveClass { return f.class }
func (f *fakePrim) Timeout() time.Duration         { return 5 * time.Second }

// Validate is static (check 20, round 5): no context, no I/O.
func (f *fakePrim) Validate(r *wardenv1.TypedRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r == nil {
		return fmt.Errorf("nil request")
	}
	return f.verr
}

func (f *fakePrim) Run(_ context.Context, _ *wardenv1.TypedRequest, sc primitives.Scope) *wardenv1.PrimitiveResult {
	f.runs.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scope = sc
	return proto.Clone(f.res).(*wardenv1.PrimitiveResult)
}

// typedResult is a recognisable typed result: R33 says it never enters the
// signed body.
func typedResult() *wardenv1.TypedResult {
	return &wardenv1.TypedResult{Result: &wardenv1.TypedResult_FileDeleteByAge{
		FileDeleteByAge: &wardenv1.FileDeleteByAgeResult{FilesDeleted: 4242, BytesFreed: 9_876_543_210, OldestAgeDays: 77, NewestAgeDays: 8},
	}}
}

func (f *fakePrim) set(st wardenv1.PrimitiveStatus, code wardenv1.PrimitiveErrorCode, typed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := &wardenv1.PrimitiveResult{Status: st, ErrorCode: code}
	if typed {
		r.Result = typedResult()
	}
	f.res = r
}

func (f *fakePrim) lastScope() primitives.Scope {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scope
}

func (f *fakePrim) refuse(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.verr = err
}

// --- the fixture ---

type execFix struct {
	*trustFix
	clk                       atomic.Int64
	restart, stat, clean, chk *fakePrim
	seq                       int
}

func newExecFix(t *testing.T) *execFix { return withExec(newTrustFix(t)) }

// withExec adds the fake clock, the primitives and the installer's store
// to fx. Call it before fx.service().
func withExec(fx *trustFix) *execFix {
	ef := &execFix{trustFix: fx}
	ef.clk.Store(fakeNow)
	fx.clock = func() time.Time { return time.Unix(ef.clk.Load(), 0) }
	ef.restart, ef.stat = newFake(clsAct), newFake(clsRead)
	ef.clean, ef.chk = newFake(clsAct), newFake(clsRead)
	fx.prims = primitives.Set{
		wardenv1.Primitive_PRIMITIVE_SERVICE_RESTART:    ef.restart,
		wardenv1.Primitive_PRIMITIVE_SERVICE_STATUS:     ef.stat,
		wardenv1.Primitive_PRIMITIVE_FILE_DELETE_BY_AGE: ef.clean,
		wardenv1.Primitive_PRIMITIVE_FS_USAGE:           ef.chk,
		// PRIMITIVE_SERVICE_RESET_FAILED (12) is allowed by the catalog
		// step "restart" but deliberately not registered.
	}
	ef.makeStore()
	return ef
}

func (ef *execFix) set(sec int64) { ef.clk.Store(sec) }
func (ef *execFix) now() int64    { return ef.clk.Load() }

func (ef *execFix) byAction() string { return filepath.Join(ef.paths.Store, "by-action") }
func (ef *execFix) byKey() string    { return filepath.Join(ef.paths.Store, "by-key") }
func (ef *execFix) wmPath() string   { return filepath.Join(ef.paths.Store, "watermark") }

// makeStore creates the store as the installer does (§4.4.2).
func (ef *execFix) makeStore() {
	mkdirMode(ef.t, ef.paths.Store, 0o700)
	mkdirMode(ef.t, ef.byAction(), 0o700)
	mkdirMode(ef.t, ef.byKey(), 0o700)
	writeMode(ef.t, ef.wmPath(), installerWatermark, 0o600)
}

// start builds the Service and installs the standard manifest (mut may
// change it; issued is its issue time).
func (ef *execFix) start(issued int64, mut func(*wardenv1.ManifestBody)) *Service {
	ef.t.Helper()
	s := ef.service()
	ef.mustInstall(s, ef.manifest(1, issued, mut))
	return s
}

func (ef *execFix) runs() int32 {
	return ef.restart.runs.Load() + ef.stat.runs.Load() + ef.clean.runs.Load() + ef.chk.runs.Load()
}

// --- envelopes ---

func (ef *execFix) next() (string, string, uint64) {
	ef.seq++
	return fmt.Sprintf("01920f3e-7c4a-7b2d-8e5f-%012x", ef.seq), fmt.Sprintf("wf-%04d:step:1", ef.seq), uint64(ef.seq) // #nosec G115 -- small positive test counter
}

func (ef *execFix) body(pb, version string, digest []byte, step string, req *wardenv1.TypedRequest, lvl wardenv1.AutonomyLevel) *wardenv1.EnvelopeBody {
	aid, key, n := ef.next()
	now := ef.now()
	return &wardenv1.EnvelopeBody{
		FormatVersion:   1,
		ActionId:        aid,
		TargetServerId:  serverA,
		PlaybookId:      pb,
		PlaybookVersion: version,
		PlaybookDigest:  digest,
		StepId:          step,
		Params:          req,
		PolicyDecision: &wardenv1.PolicyDecision{
			DecisionId: decisionID, AutonomyLevel: lvl, PolicyBundleDigest: h32(0x70),
		},
		CreatedAt:       now - 10,
		ExpiresAt:       now + 290,
		IdempotencyKey:  key,
		EnvelopeCounter: n,
	}
}

func reqRestart() *wardenv1.TypedRequest {
	return &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceRestart{ServiceRestart: &wardenv1.ServiceRestartRequest{Unit: "nginx.service"}}}
}

func reqStatus() *wardenv1.TypedRequest {
	return &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceStatus{ServiceStatus: &wardenv1.ServiceStatusRequest{Unit: "nginx.service"}}}
}

func reqClean() *wardenv1.TypedRequest {
	return &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_FileDeleteByAge{FileDeleteByAge: &wardenv1.FileDeleteByAgeRequest{
		Root: wardenv1.FileDeleteRoot_FILE_DELETE_ROOT_VAR_LOG_ROTATED, MinAgeDays: 7, MaxFiles: 100,
	}}}
}

func reqUsage() *wardenv1.TypedRequest {
	return &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_FsUsage{FsUsage: &wardenv1.FsUsageRequest{MountPath: "/"}}}
}

// srRestart is an act step of service-recover (catalog 2.0.1, ceiling L2;
// manifest ceiling L1, rate limit: catalog default 3).
func (ef *execFix) srRestart() *wardenv1.EnvelopeBody {
	return ef.body("service-recover", "2.0.1", h32(0x62), "restart", reqRestart(), lvL1)
}

// srStatus is a read step of service-recover.
func (ef *execFix) srStatus() *wardenv1.EnvelopeBody {
	return ef.body("service-recover", "2.0.1", h32(0x62), "status", reqStatus(), lvL1)
}

// dcClean is an act step of disk-cleanup (catalog 1.4.0, ceiling L2, 10
// per hour; manifest ceiling L2, 5 per hour).
func (ef *execFix) dcClean() *wardenv1.EnvelopeBody {
	return ef.body("disk-cleanup", "1.4.0", h32(0x61), "clean", reqClean(), lvL2)
}

// dcCheck is a read step of disk-cleanup.
func (ef *execFix) dcCheck() *wardenv1.EnvelopeBody {
	return ef.body("disk-cleanup", "1.4.0", h32(0x61), "check", reqUsage(), lvL2)
}

func sealEnvelopeWith(tb testing.TB, k edKey, body []byte) []byte {
	tb.Helper()
	return detMarshal(tb, &wardenv1.SignedEnvelope{
		KeyId:     sha(k.pub),
		Body:      body,
		Signature: ed25519.Sign(k.priv, append([]byte(litEnvelope), body...)),
	})
}

func (ef *execFix) seal(b *wardenv1.EnvelopeBody) []byte {
	return sealEnvelopeWith(ef.t, ef.env, detMarshal(ef.t, b))
}

// --- replies ---

type execOut struct {
	body       *wardenv1.ExecutorResultBody
	signedBody []byte
	prim       *wardenv1.PrimitiveResult
}

func (ef *execFix) decodeExec(out []byte) execOut {
	ef.t.Helper()
	var r wardenv1.ExecuteReply
	if err := proto.Unmarshal(out, &r); err != nil {
		ef.t.Fatalf("ExecuteReply: %v", err)
	}
	if r.GetSignedResult() == nil {
		ef.t.Fatal("ExecuteReply without signed_result (an unsigned reply is no reply)")
	}
	raw := ef.signedBody(ef.st, r.GetSignedResult(), nil, litResult)
	var b wardenv1.ExecutorResultBody
	if err := proto.Unmarshal(raw, &b); err != nil {
		ef.t.Fatalf("ExecutorResultBody: %v", err)
	}
	if b.GetFormatVersion() != 1 || b.GetOutcome() == 0 || b.GetReceivedAt() == 0 || b.GetSignedAt() == 0 {
		ef.t.Fatalf("result body: format %d outcome %v received_at %d signed_at %d",
			b.GetFormatVersion(), b.GetOutcome(), b.GetReceivedAt(), b.GetSignedAt())
	}
	if string(b.GetBootId()) != string(ef.st.BootID[:]) {
		ef.t.Fatal("result boot_id is not State.BootID")
	}
	if b.GetServerId() != serverA {
		ef.t.Fatalf("result server_id %q", b.GetServerId())
	}
	return execOut{body: &b, signedBody: raw, prim: r.GetPrimitiveResult()}
}

func (ef *execFix) execOn(s *Service, peer ipcserver.Peer, raw []byte) execOut {
	ef.t.Helper()
	out, err := s.Dispatch(context.Background(), ef.request(peer, ipcserver.TypeExecute, raw))
	if err != nil {
		ef.t.Fatalf("EXECUTE: %v", err)
	}
	o := ef.decodeExec(out)
	if string(o.body.GetEnvelopeSha256()) != string(sha(raw)) {
		ef.t.Fatal("envelope_sha256 is not SHA-256 of the payload")
	}
	if int(o.body.GetReceivedLength()) != len(raw) {
		ef.t.Fatalf("received_length %d, want %d", o.body.GetReceivedLength(), len(raw))
	}
	return o
}

func (ef *execFix) exec(s *Service, raw []byte) execOut {
	ef.t.Helper()
	return ef.execOn(s, ipcserver.PeerAgent, raw)
}

func (ef *execFix) send(s *Service, b *wardenv1.EnvelopeBody) execOut {
	ef.t.Helper()
	return ef.exec(s, ef.seal(b))
}

func wantRejected(t *testing.T, o execOut, code rcode) {
	t.Helper()
	b := o.body
	if b.GetOutcome() != outRejected || b.GetRejectionCode() != code {
		t.Fatalf("outcome %v %v, want REJECTED %v", b.GetOutcome(), b.GetRejectionCode(), code)
	}
	if b.GetPrimitiveStatus() != 0 || b.GetPrimitiveErrorCode() != 0 || b.ExitStatus != nil || b.GetStartedAt() != 0 || b.GetFinishedAt() != 0 {
		t.Fatalf("a rejection carries primitive fields: %v", b)
	}
	if o.prim != nil {
		t.Fatal("a rejection carries a primitive_result")
	}
}

func wantExecuted(t *testing.T, o execOut, st wardenv1.PrimitiveStatus) {
	t.Helper()
	b := o.body
	if b.GetOutcome() != outExecuted || b.GetPrimitiveStatus() != st || b.GetRejectionCode() != 0 {
		t.Fatalf("outcome %v status %v rejection %v, want EXECUTED %v", b.GetOutcome(), b.GetPrimitiveStatus(), b.GetRejectionCode(), st)
	}
	if b.GetStartedAt() == 0 || b.GetFinishedAt() < b.GetStartedAt() {
		t.Fatalf("started_at %d finished_at %d", b.GetStartedAt(), b.GetFinishedAt())
	}
	if b.GetStoredState() != 0 || b.StoredActionId != nil {
		t.Fatal("an executed result carries stored_* fields")
	}
}

func (ef *execFix) accept(s *Service, b *wardenv1.EnvelopeBody) execOut {
	ef.t.Helper()
	o := ef.send(s, b)
	if o.body.GetOutcome() != outExecuted {
		ef.t.Fatalf("envelope %s rejected %v, want EXECUTED", b.GetActionId(), o.body.GetRejectionCode())
	}
	return o
}

// --- store inspection (independent of the store package's decoders) ---

func hexName(v string) string { return hex.EncodeToString(sha([]byte(v))) }

func (ef *execFix) names(dir string) []string {
	ef.t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		ef.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func (ef *execFix) wantStoreEmpty() {
	ef.t.Helper()
	if a, k := ef.names(ef.byAction()), ef.names(ef.byKey()); len(a)+len(k) != 0 {
		ef.t.Fatalf("store written by a rejected envelope: by-action %v by-key %v", a, k)
	}
	b, err := os.ReadFile(ef.wmPath())
	if err != nil || string(b) != string(installerWatermark) {
		ef.t.Fatalf("watermark changed by a rejected envelope: %x %v", b, err)
	}
}

func (ef *execFix) file(p string) []byte {
	ef.t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		ef.t.Fatalf("%s: %v", p, err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		ef.t.Fatalf("%s: mode %v, want regular 0600", p, fi.Mode())
	}
	b, err := os.ReadFile(filepath.Clean(p))
	if err != nil {
		ef.t.Fatal(err)
	}
	return b
}

func (ef *execFix) actionRecord(aid string) *wardenv1.ActionRecord {
	ef.t.Helper()
	var r wardenv1.ActionRecord
	if err := proto.Unmarshal(ef.file(filepath.Join(ef.byAction(), hexName(aid))), &r); err != nil {
		ef.t.Fatal(err)
	}
	return &r
}

func (ef *execFix) keyRecord(key string) *wardenv1.KeyRecord {
	ef.t.Helper()
	var r wardenv1.KeyRecord
	if err := proto.Unmarshal(ef.file(filepath.Join(ef.byKey(), hexName(key))), &r); err != nil {
		ef.t.Fatal(err)
	}
	return &r
}

func (ef *execFix) putKeyRecord(key string, r *wardenv1.KeyRecord) {
	writeMode(ef.t, filepath.Join(ef.byKey(), hexName(key)), detMarshal(ef.t, r), 0o600)
}

func (ef *execFix) watermark() *wardenv1.Watermark {
	ef.t.Helper()
	var w wardenv1.Watermark
	if err := proto.Unmarshal(ef.file(ef.wmPath()), &w); err != nil {
		ef.t.Fatal(err)
	}
	return &w
}

func frozenIDs(ts *wardenv1.TrustStateFile) []string {
	var out []string
	for _, f := range ts.GetFrozen() {
		out = append(out, f.GetPlaybookId())
	}
	return out
}

// --- log capture ---

type logLine struct {
	level slog.Level
	text  string
}

type captureHandler struct {
	mu    *sync.Mutex
	lines *[]logLine
	attrs []slog.Attr
}

func (h captureHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h captureHandler) Handle(_ context.Context, r slog.Record) error {
	var sb strings.Builder
	sb.WriteString(r.Message)
	add := func(a slog.Attr) bool {
		fmt.Fprintf(&sb, " %s=%v", a.Key, a.Value.Any())
		return true
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(add)
	h.mu.Lock()
	defer h.mu.Unlock()
	*h.lines = append(*h.lines, logLine{level: r.Level, text: sb.String()})
	return nil
}

func (h captureHandler) WithAttrs(as []slog.Attr) slog.Handler {
	h.attrs = append(append([]slog.Attr(nil), h.attrs...), as...)
	return h
}

func (h captureHandler) WithGroup(string) slog.Handler { return h }

// captureLogs replaces the default logger until the test ends. Tests that
// call it must not run in parallel.
func captureLogs(t *testing.T) func() []logLine {
	t.Helper()
	var mu sync.Mutex
	var lines []logLine
	old := slog.Default()
	slog.SetDefault(slog.New(captureHandler{mu: &mu, lines: &lines}))
	t.Cleanup(func() { slog.SetDefault(old) })
	return func() []logLine {
		mu.Lock()
		defer mu.Unlock()
		return append([]logLine(nil), lines...)
	}
}

// fillStrays writes n junk files into dir, each counted as an unreadable
// record (§4.4.5, R26).
func fillStrays(t *testing.T, dir string, n int) {
	t.Helper()
	for i := range n {
		p := filepath.Join(dir, fmt.Sprintf("%064x", i))
		if err := os.WriteFile(p, []byte{0xff}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
