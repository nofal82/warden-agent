package agent_test

// Attack and failure tests for executor reply forwarding (issue #63):
// agent-api R28 (exact signed bytes, unsigned bodies withheld, never
// replaced), R35 and PR #62 review MEDIUM 2 (typed result omitted with its
// reason), R31 and AC24 (reorder hold), R38 (one RecoveryReport per new
// recovery_id), redaction R18 and R42. Written before the implementation;
// they fail against the stubs.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/ipc"
	"github.com/nofal82/warden-agent/redact"
)

const (
	kindEnv    = agentapiv1.ReplyKind_REPLY_KIND_ENVELOPE_RESULT
	kindTrust  = agentapiv1.ReplyKind_REPLY_KIND_TRUST_RESULT
	kindStatus = agentapiv1.ReplyKind_REPLY_KIND_STATUS
)

// R28: the signed container is carried as the exact bytes received, for
// all three kinds, and KindOf maps each request type to its kind.
func TestBuildReportSignedExact(t *testing.T) {
	t.Parallel()
	boot := bootID(0x16)
	prim := fwdMarshal(t, &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED, StartedAt: 1, FinishedAt: 2})
	// A non-canonical container (fields in reverse order) proves the bytes
	// are carried, never re-marshalled.
	body := statusBytes(t, boot, 7, nil)
	var rev []byte
	rev = protowire.AppendTag(rev, 3, protowire.BytesType)
	rev = protowire.AppendBytes(rev, bytes.Repeat([]byte{0x53}, 64))
	rev = protowire.AppendTag(rev, 2, protowire.BytesType)
	rev = protowire.AppendBytes(rev, body)
	rev = protowire.AppendTag(rev, 1, protowire.BytesType)
	rev = protowire.AppendBytes(rev, bytes.Repeat([]byte{0x4b}, 32))
	cases := []struct {
		typ  ipc.Type
		kind agentapiv1.ReplyKind
		r    ipc.Reply
	}{
		{ipc.TypeStatus, kindStatus, ipc.Reply{Type: 0x81, Signed: rev}},
		{ipc.TypeExecute, kindEnv, ipc.Reply{Type: 0x82, Signed: container(t, resultBytes(t, boot, 8)), PrimitiveResult: prim}},
		{ipc.TypeInstallManifest, kindTrust, ipc.Reply{Type: 0x85, Signed: container(t, trustBytes(t, boot, 9))}},
	}
	for _, tc := range cases {
		if got := agent.KindOf(tc.typ); got != tc.kind {
			t.Errorf("KindOf(%#x) = %v, want %v", byte(tc.typ), got, tc.kind)
		}
		want := append([]byte(nil), tc.r.Signed...)
		p, err := agent.BuildReport(context.Background(), tc.kind, tc.r, noMatch, identityRedact)
		if err != nil {
			t.Fatalf("%v: BuildReport: %v", tc.kind, err)
		}
		sr := p.GetSignedReply()
		if sr.GetKind() != tc.kind || !bytes.Equal(sr.GetSigned(), want) {
			t.Fatalf("%v: kind %v signed %x, want the received bytes %x", tc.kind, sr.GetKind(), sr.GetSigned(), want)
		}
		if len(sr.GetUnsignedBody()) != 0 || sr.GetUnsignedBodyWithheld() != 0 {
			t.Fatalf("%v: unsigned fields set beside a signed container", tc.kind)
		}
	}
}

// redaction R18: with no detector match the unsigned body goes byte for
// byte, for both body types.
func TestBuildReportUnsignedForwarded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind agentapiv1.ReplyKind
		r    ipc.Reply
	}{
		{kindStatus, ipc.Reply{Type: 0x81, UnsignedBody: statusBytes(t, bootID(1), 0, nil)}},
		{kindTrust, ipc.Reply{Type: 0x85, UnsignedBody: trustBytes(t, bootID(1), 0)}},
	} {
		want := append([]byte(nil), tc.r.UnsignedBody...)
		var scanned []string
		scan := func(_ context.Context, s string) (bool, error) { scanned = append(scanned, s); return false, nil }
		p, err := agent.BuildReport(context.Background(), tc.kind, tc.r, scan, identityRedact)
		if err != nil {
			t.Fatalf("%v: BuildReport: %v", tc.kind, err)
		}
		sr := p.GetSignedReply()
		if !bytes.Equal(sr.GetUnsignedBody(), want) || sr.GetUnsignedBodyWithheld() != 0 || len(sr.GetSigned()) != 0 {
			t.Fatalf("%v: report %v, want the body unchanged and nothing withheld", tc.kind, sr)
		}
		if !contains(scanned, fwdServerA) {
			t.Fatalf("%v: server_id was not scanned (R18); scanned %q", tc.kind, scanned)
		}
	}
}

// R28, redaction R18 and R42: a match, an undecodable body, a scan error
// and unavailable rules each withhold the body; it is absent, never
// replaced by other bytes.
func TestBuildReportWithheld(t *testing.T) {
	t.Parallel()
	good := statusBytes(t, bootID(1), 0, nil)
	matchServer := func(_ context.Context, s string) (bool, error) { return s == fwdServerA, nil }
	rulesGone := func(context.Context, string) (bool, error) {
		return false, fmt.Errorf("self-test: %w", redact.ErrRulesUnavailable)
	}
	otherErr := func(context.Context, string) (bool, error) { return false, errors.New("deadline") }
	const (
		match = agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_MATCH
		rerr  = agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_ERROR
		rules = agentapiv1.WithheldReason_WITHHELD_REASON_REDACTION_RULES_UNAVAILABLE
	)
	cases := []struct {
		name string
		kind agentapiv1.ReplyKind
		body []byte
		scan agent.ScanFunc
		want agentapiv1.WithheldReason
	}{
		{"detector match in server_id", kindStatus, good, matchServer, match},
		{"garbage body", kindStatus, []byte("FAKE-NOT-A-PROTO"), noMatch, rerr},
		{"scan error", kindStatus, good, otherErr, rerr},
		{"rules unavailable (wrapped)", kindStatus, good, rulesGone, rules},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			typ := byte(0x81)
			if tc.kind == kindTrust {
				typ = 0x85
			}
			p, err := agent.BuildReport(context.Background(), tc.kind, ipc.Reply{Type: typ, UnsignedBody: tc.body}, tc.scan, identityRedact)
			if err != nil {
				t.Fatalf("BuildReport: %v (a withheld body is still reported)", err)
			}
			sr := p.GetSignedReply()
			if sr.GetUnsignedBodyWithheld() != tc.want {
				t.Fatalf("withheld = %v, want %v", sr.GetUnsignedBodyWithheld(), tc.want)
			}
			if sr.UnsignedBody != nil || len(sr.GetSigned()) != 0 || sr.GetKind() != tc.kind {
				t.Fatalf("withheld body replaced: unsigned %x signed %x kind %v", sr.UnsignedBody, sr.GetSigned(), sr.GetKind())
			}
		})
	}
}

// R35, PR #62 review MEDIUM 2: the typed result is redacted, checked and
// re-encoded, or omitted with its reason; the signed result always goes.
func TestBuildReportPrimitiveResult(t *testing.T) {
	t.Parallel()
	valid := &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED, StartedAt: 1, FinishedAt: 2}
	undeclared := fwdMarshal(t, &wardenv1.PrimitiveResult{Status: 99, StartedAt: 1, FinishedAt: 2})
	big := &wardenv1.FsLargestEntriesResult{}
	for i := range 50 {
		big.Entries = append(big.Entries, &wardenv1.FsLargestEntry{Path: fmt.Sprintf("d%02d/", i) + strings.Repeat("p", 4000), SizeBytes: 1})
	}
	bigResult := &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED, StartedAt: 1, FinishedAt: 2,
		Result: &wardenv1.TypedResult{Result: &wardenv1.TypedResult_FsLargestEntries{FsLargestEntries: big}}}
	if n := proto.Size(bigResult); n <= agent.MaxResultBytes {
		t.Fatalf("oversize fixture is %d bytes", n)
	}
	toBig := func(context.Context, *wardenv1.PrimitiveResult) (*wardenv1.PrimitiveResult, error) {
		return bigResult, nil
	}
	failing := func(context.Context, *wardenv1.PrimitiveResult) (*wardenv1.PrimitiveResult, error) {
		return nil, errors.New("pairing failure")
	}
	const (
		size = agentapiv1.OmitReason_OMIT_REASON_SIZE
		red  = agentapiv1.OmitReason_OMIT_REASON_REDACTION
		none = agentapiv1.OmitReason_OMIT_REASON_UNSPECIFIED
	)
	cases := []struct {
		name   string
		prim   []byte
		redact agent.RedactResultFunc
		want   agentapiv1.OmitReason
	}{
		{"undeclared enum (CheckDeclared)", undeclared, identityRedact, red},
		{"nil RedactResultFunc", fwdMarshal(t, valid), nil, red},
		{"redacted result over MaxResultBytes", fwdMarshal(t, valid), toBig, size},
		{"redaction error", fwdMarshal(t, valid), failing, red},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signed := container(t, resultBytes(t, bootID(2), 3))
			p, err := agent.BuildReport(context.Background(), kindEnv, ipc.Reply{Type: 0x82, Signed: signed, PrimitiveResult: tc.prim}, noMatch, tc.redact)
			if err != nil {
				t.Fatalf("BuildReport: %v (the signed result must still be enqueued)", err)
			}
			sr := p.GetSignedReply()
			if !bytes.Equal(sr.GetSigned(), signed) {
				t.Fatal("signed result not carried unchanged")
			}
			if tc.want == none {
				if sr.GetPrimitiveResultOmitted() || !proto.Equal(sr.GetPrimitiveResult(), valid) {
					t.Fatalf("result %v omitted=%v, want it forwarded", sr.GetPrimitiveResult(), sr.GetPrimitiveResultOmitted())
				}
				return
			}
			if !sr.GetPrimitiveResultOmitted() || sr.GetPrimitiveResultOmittedReason() != tc.want || sr.PrimitiveResult != nil {
				t.Fatalf("omitted=%v reason=%v result=%v; want omitted with %v and no result",
					sr.GetPrimitiveResultOmitted(), sr.GetPrimitiveResultOmittedReason(), sr.GetPrimitiveResult(), tc.want)
			}
		})
	}
}

// --- R31 / AC24: reorder hold ---------------------------------------------

// newRelay starts a Relay with hold h whose Enqueue is s (nil s: no
// outbox yet).
func newRelay(t *testing.T, h time.Duration, s *sink, rec *agent.RecoveryLog) *agent.Relay {
	t.Helper()
	cfg := agent.RelayConfig{Scan: noMatch, Redact: identityRedact, Recovery: rec, Hold: h, Log: discard()}
	if s != nil {
		cfg.Enqueue = s.enqueue
	}
	r := agent.NewRelay(cfg)
	go r.Run(runCtx(t))
	return r
}

// AC24: out of order within the hold while an earlier request is
// outstanding: queued in result_sequence order.
func TestRelayRestoresOrder(t *testing.T) {
	t.Parallel()
	s, boot := newSink(), bootID(0xa1)
	r := newRelay(t, 2*time.Second, s, nil)
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 4), nil) // first of the boot, nothing outstanding
	s.waitLen(t, 1, 500*time.Millisecond)
	done5 := r.OnSent(ipc.TypeStatus)
	done6 := r.OnSent(ipc.TypeStatus)
	done6(signedStatus(t, boot, 6), nil)
	time.Sleep(50 * time.Millisecond)
	if n := s.len(); n != 1 {
		t.Fatalf("sequence 6 queued before 5 while 5's request was outstanding (%d queued)", n)
	}
	done5(signedStatus(t, boot, 5), nil)
	got := statusSeqs(t, s.waitLen(t, 3, time.Second))
	if fmt.Sprint(got) != "[4 5 6]" {
		t.Fatalf("queued %v, want [4 5 6]", got)
	}
}

// AC24: a reply whose predecessor never arrives is queued after the hold,
// never later.
func TestRelayHoldExpires(t *testing.T) {
	t.Parallel()
	s, boot := newSink(), bootID(0xa2)
	const hold = 150 * time.Millisecond
	r := newRelay(t, hold, s, nil)
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 4), nil)
	s.waitLen(t, 1, 500*time.Millisecond)
	_ = r.OnSent(ipc.TypeExecute) // outstanding for ever
	start := time.Now()
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 6), nil)
	time.Sleep(hold / 3)
	if s.len() != 1 {
		t.Fatal("sequence 6 queued at once despite the gap and an outstanding request")
	}
	got := statusSeqs(t, s.waitLen(t, 2, hold+time.Second))
	if el := time.Since(start); el < hold-20*time.Millisecond {
		t.Fatalf("released after %v, before the %v hold", el, hold)
	}
	if fmt.Sprint(got) != "[4 6]" {
		t.Fatalf("queued %v, want [4 6] (the gap stays visible)", got)
	}
}

// AC24: the first reply of a boot is queued at once with nothing earlier
// outstanding, and held at most Hold when something is.
func TestRelayFirstReplyOfBoot(t *testing.T) {
	t.Parallel()
	const hold = 300 * time.Millisecond
	s := newSink()
	r := newRelay(t, hold, s, nil)
	start := time.Now()
	r.OnSent(ipc.TypeStatus)(signedStatus(t, bootID(0xb1), 9), nil)
	s.waitLen(t, 1, hold/3)
	_ = r.OnSent(ipc.TypeExecute) // earlier request, never answered
	r.OnSent(ipc.TypeStatus)(signedStatus(t, bootID(0xb2), 1), nil)
	time.Sleep(hold / 3)
	if s.len() != 1 {
		t.Fatal("first reply of a new boot queued at once while an earlier request was outstanding")
	}
	s.waitLen(t, 2, hold+500*time.Millisecond)
	if el := time.Since(start); el > hold+500*time.Millisecond {
		t.Fatalf("held %v, more than the %v hold", el, hold)
	}
}

// R31: a body that cannot be decoded is queued in arrival order, not held.
func TestRelayUndecodableArrivalOrder(t *testing.T) {
	t.Parallel()
	s := newSink()
	r := newRelay(t, 2*time.Second, s, nil)
	_ = r.OnSent(ipc.TypeExecute) // outstanding
	g1 := ipc.Reply{Type: 0x81, Signed: container(t, []byte("FAKE-GARBAGE-1"))}
	g2 := ipc.Reply{Type: 0x81, Signed: []byte("FAKE-NOT-A-CONTAINER-2")}
	r.OnSent(ipc.TypeStatus)(g1, nil)
	r.OnSent(ipc.TypeStatus)(g2, nil)
	got := s.waitLen(t, 2, 500*time.Millisecond)
	if !bytes.Equal(got[0].GetSignedReply().GetSigned(), g1.Signed) || !bytes.Equal(got[1].GetSignedReply().GetSigned(), g2.Signed) {
		t.Fatal("undecodable replies not queued in arrival order")
	}
}

// R28, executor-ipc R47: replies before the outbox is open (the STATUS at
// start) are kept and queued, in order, by SetEnqueue.
func TestRelayBeforeSetEnqueue(t *testing.T) {
	t.Parallel()
	r := newRelay(t, 100*time.Millisecond, nil, nil)
	boot := bootID(0xc1)
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 1), nil)
	r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 2), nil)
	time.Sleep(150 * time.Millisecond)
	s := newSink()
	r.SetEnqueue(s.enqueue)
	if got := statusSeqs(t, s.waitLen(t, 2, time.Second)); fmt.Sprint(got) != "[1 2]" {
		t.Fatalf("queued %v at SetEnqueue, want [1 2]", got)
	}
}

// R28, R31: refusals and errors are not enqueued, but they end the
// outstanding request, so a held reply is released at once.
func TestRelayRefusalEndsOutstanding(t *testing.T) {
	t.Parallel()
	for _, end := range []struct {
		name  string
		reply ipc.Reply
		err   error
	}{
		{"refusal", refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED), nil},
	} {
		t.Run(end.name, func(t *testing.T) {
			t.Parallel()
			s, boot := newSink(), bootID(0xd1)
			r := newRelay(t, 3*time.Second, s, nil)
			r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 4), nil)
			s.waitLen(t, 1, 500*time.Millisecond)
			doneA := r.OnSent(ipc.TypeExecute)
			r.OnSent(ipc.TypeStatus)(signedStatus(t, boot, 6), nil)
			doneA(end.reply, end.err)
			got := s.waitLen(t, 2, time.Second)
			time.Sleep(50 * time.Millisecond)
			if n := s.len(); n != 2 || fmt.Sprint(statusSeqs(t, got)) != "[4 6]" {
				t.Fatalf("queued %d payloads %v; want [4 6] and no report of the %s", n, statusSeqs(t, s.all()), end.name)
			}
		})
	}
}

// --- R38: recovery reports -------------------------------------------------

func recoveryID(b byte) []byte { return bytes.Repeat([]byte{b}, agent.RecoveryIDBytes) }

func recoveryStatus(t *testing.T, boot []byte, seq uint64, id []byte) ipc.Reply {
	t.Helper()
	body := statusBytes(t, boot, seq, func(s *wardenv1.ExecutorStatusBody) {
		s.RecoveryPending, s.RecoveryId = true, id
	})
	return ipc.Reply{Type: 0x81, Signed: container(t, body)}
}

func recoveryReports(ps []*agentapiv1.OutboxPayload) [][]byte {
	var out [][]byte
	for _, p := range ps {
		if rr := p.GetRecoveryReport(); rr != nil {
			out = append(out, rr.GetRecoveryId())
		}
	}
	return out
}

func openLog(t *testing.T, dir string) *agent.RecoveryLog {
	t.Helper()
	l, err := agent.OpenRecoveryLog(dir)
	if err != nil {
		t.Fatalf("OpenRecoveryLog: %v", err)
	}
	return l
}

// R38: one RecoveryReport per new recovery_id; none for the same ID again,
// also after the record is reopened (an agent restart).
func TestRelayRecoveryReportOnce(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	id, boot := recoveryID(0x24), bootID(0xe1)
	s := newSink()
	r := newRelay(t, 50*time.Millisecond, s, openLog(t, dir))
	r.OnSent(ipc.TypeStatus)(recoveryStatus(t, boot, 1, id), nil)
	r.OnSent(ipc.TypeStatus)(recoveryStatus(t, boot, 2, id), nil)
	s.waitLen(t, 3, time.Second)
	time.Sleep(50 * time.Millisecond)
	if got := recoveryReports(s.all()); len(got) != 1 || !bytes.Equal(got[0], id) {
		t.Fatalf("recovery reports %x, want exactly one for %x", got, id)
	}
	s2 := newSink()
	r2 := newRelay(t, 50*time.Millisecond, s2, openLog(t, dir))
	r2.OnSent(ipc.TypeStatus)(recoveryStatus(t, bootID(0xe2), 1, id), nil)
	s2.waitLen(t, 1, time.Second)
	time.Sleep(50 * time.Millisecond)
	if got := recoveryReports(s2.all()); len(got) != 0 {
		t.Fatalf("after reopening: recovery reports %x, want none", got)
	}
}

// R38: the record keeps the last RecoveryKeep IDs; a fifth evicts the
// oldest.
func TestRecoveryLogKeepsFour(t *testing.T) {
	t.Parallel()
	if agent.RecoveryKeep != 4 {
		t.Fatalf("RecoveryKeep = %d, want 4 (R38)", agent.RecoveryKeep)
	}
	l := openLog(t, t.TempDir())
	for b := byte(1); b <= 5; b++ {
		if ok, err := l.Report(recoveryID(b)); err != nil || !ok {
			t.Fatalf("Report(new %d) = %v, %v; want true", b, ok, err)
		}
	}
	if ok, err := l.Report(recoveryID(2)); err != nil || ok {
		t.Fatalf("Report(kept 2) = %v, %v; want false", ok, err)
	}
	if ok, err := l.Report(recoveryID(1)); err != nil || !ok {
		t.Fatalf("Report(evicted 1) = %v, %v; want true", ok, err)
	}
}

// R38, R29: a corrupt record is treated as empty (at most a repeated hint,
// never a missed one), and the record is a 0600 file in the directory.
func TestRecoveryLogCorruptAndMode(t *testing.T) {
	t.Parallel()
	for _, junk := range [][]byte{[]byte("FAKE-CORRUPT"), bytes.Repeat([]byte{7}, agent.RecoveryIDBytes*(agent.RecoveryKeep+1))} {
		dir := t.TempDir()
		path := filepath.Join(dir, agent.RecoveryFile)
		if err := os.WriteFile(path, junk, 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := agent.OpenRecoveryLog(dir)
		if err != nil {
			t.Fatalf("OpenRecoveryLog on a corrupt file: %v (treat as empty)", err)
		}
		if ok, err := l.Report(recoveryID(7)); err != nil || !ok {
			t.Fatalf("Report after corrupt record = %v, %v; want true", ok, err)
		}
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
			t.Fatalf("record %s: %v, %v; want a regular 0600 file", path, fi, err)
		}
		if ok, _ := openLog(t, dir).Report(recoveryID(7)); ok {
			t.Fatal("rewritten record lost the reported ID")
		}
	}
}

// FuzzBuildReport: never panics; a non-refusal reply with signed bytes is
// always reported, carrying exactly those bytes (R28: signed bytes are
// never withheld or touched); a refusal is never reported.
func FuzzBuildReport(f *testing.F) {
	boot := bootID(0x16)
	f.Add(uint8(0), false, container(f, resultBytes(f, boot, 1)), []byte(nil), fwdMarshal(f, &wardenv1.PrimitiveResult{Status: 1}))
	f.Add(uint8(1), false, container(f, trustBytes(f, boot, 2)), []byte(nil), []byte(nil))
	f.Add(uint8(2), false, container(f, statusBytes(f, boot, 3, nil)), []byte(nil), []byte(nil))
	f.Add(uint8(2), false, []byte(nil), statusBytes(f, boot, 0, nil), []byte(nil))
	f.Add(uint8(1), false, []byte(nil), []byte("FAKE-GARBAGE"), []byte(nil))
	f.Add(uint8(0), false, []byte{0xff}, []byte(nil), []byte{0x08, 0x63})
	f.Add(uint8(0), true, []byte(nil), []byte(nil), []byte(nil))
	kinds := []agentapiv1.ReplyKind{kindEnv, kindTrust, kindStatus}
	types := []byte{0x82, 0x85, 0x81}
	f.Fuzz(func(t *testing.T, k uint8, refused bool, signed, unsigned, prim []byte) {
		i := int(k) % 3
		r := ipc.Reply{Type: types[i], Signed: signed, UnsignedBody: unsigned, PrimitiveResult: prim}
		if refused {
			r = refusal(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY)
		}
		want := append([]byte(nil), signed...)
		p, err := agent.BuildReport(context.Background(), kinds[i], r, noMatch, identityRedact)
		if refused {
			if !errors.Is(err, agent.ErrNoReport) {
				t.Fatalf("refusal: err = %v, want ErrNoReport", err)
			}
			return
		}
		if len(signed) == 0 {
			return
		}
		if err != nil {
			t.Fatalf("signed reply not reported: %v", err)
		}
		if !bytes.Equal(p.GetSignedReply().GetSigned(), want) || !bytes.Equal(signed, want) {
			t.Fatal("signed bytes changed")
		}
	})
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
