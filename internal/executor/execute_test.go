//go:build wardentest

package executor

// Attack tests for EXECUTE (issue #77): the gate 2 envelope sweep through
// Service.Dispatch and Service.Early, the stateful checks 22–28 with 23a,
// the result binding of executor-ipc R32, R33, R36a, R37, the freeze and
// rate limits of R40–R43 and the trust-state list limit of §4.4a (OQ30).

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/trustdoc"
)

// TestExecuteGate2Sweep: every case is REJECTED with its code, no primitive
// runs and nothing is written to the store.
func TestExecuteGate2Sweep(t *testing.T) {
	other := func(ef *execFix) edKey { return newEd(ef.t) }
	cases := []struct {
		name       string
		noManifest bool
		manifest   func(*wardenv1.ManifestBody)
		arm        func(*execFix)
		raw        func(*execFix) []byte
		want       rcode
	}{
		{name: "expired", want: rcExpired, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.CreatedAt, b.ExpiresAt = ef.now()-400, ef.now()-61
			return ef.seal(b)
		}},
		{name: "not yet valid", want: rcNotYetValid, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.CreatedAt, b.ExpiresAt = ef.now()+61, ef.now()+300
			return ef.seal(b)
		}},
		{name: "wrong host", want: rcWrongHost, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.TargetServerId = serverB
			return ef.seal(b)
		}},
		{name: "unknown playbook", want: rcUnknownPB, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.PlaybookId = "web-restart"
			return ef.seal(b)
		}},
		{name: "playbook not enabled", want: rcNotEnabled, manifest: func(m *wardenv1.ManifestBody) {
			m.Playbooks = m.Playbooks[1:] // only service-recover
		}, raw: func(ef *execFix) []byte { return ef.seal(ef.dcClean()) }},
		{name: "older version", want: rcVersion, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.PlaybookVersion = "2.0.0"
			return ef.seal(b)
		}},
		{name: "newer version", want: rcVersion, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.PlaybookVersion = "2.0.2"
			return ef.seal(b)
		}},
		{name: "digest one bit", want: rcDigest, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.PlaybookDigest[31] ^= 1
			return ef.seal(b)
		}},
		{name: "digest of another playbook", want: rcDigest, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.PlaybookDigest = h32(0x61)
			return ef.seal(b)
		}},
		{name: "bad signature bit", want: rcBadSignature, raw: func(ef *execFix) []byte {
			body := detMarshal(ef.t, ef.srRestart())
			sig := ed25519.Sign(ef.env.priv, append([]byte(litEnvelope), body...))
			sig[5] ^= 0x10
			return detMarshal(ef.t, &wardenv1.SignedEnvelope{KeyId: sha(ef.env.pub), Body: body, Signature: sig})
		}},
		{name: "signed by another key under the envelope key id", want: rcBadSignature, raw: func(ef *execFix) []byte {
			body := detMarshal(ef.t, ef.srRestart())
			k := other(ef)
			return detMarshal(ef.t, &wardenv1.SignedEnvelope{KeyId: sha(ef.env.pub), Body: body,
				Signature: ed25519.Sign(k.priv, append([]byte(litEnvelope), body...))})
		}},
		{name: "signed without domain", want: rcBadSignature, raw: func(ef *execFix) []byte {
			body := detMarshal(ef.t, ef.srRestart())
			return detMarshal(ef.t, &wardenv1.SignedEnvelope{KeyId: sha(ef.env.pub), Body: body, Signature: ed25519.Sign(ef.env.priv, body)})
		}},
		{name: "signed by the manifest key", want: rcUnknownKey, raw: func(ef *execFix) []byte {
			return sealEnvelopeWith(ef.t, ef.man, detMarshal(ef.t, ef.srRestart()))
		}},
		{name: "untrusted key", want: rcUnknownKey, raw: func(ef *execFix) []byte {
			return sealEnvelopeWith(ef.t, other(ef), detMarshal(ef.t, ef.srRestart()))
		}},
		{name: "malformed bytes", want: rcMalformed, raw: func(*execFix) []byte { return []byte("\x0a\x05abc") }},
		{name: "body invalid", want: rcBodyInvalid, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.IdempotencyKey = "../../etc"
			return ef.seal(b)
		}},
		{name: "step not in playbook", want: rcStep, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.StepId = "clean" // a step of disk-cleanup
			return ef.seal(b)
		}},
		{name: "primitive not in step", want: rcPrimNotInStep, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.Params = reqStatus() // service_status is in "status", not "restart"
			return ef.seal(b)
		}},
		{name: "primitive of another playbook", want: rcPrimNotInStep, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.Params = reqClean()
			return ef.seal(b)
		}},
		{name: "no primitive registered", want: rcParams, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.Params = &wardenv1.TypedRequest{Request: &wardenv1.TypedRequest_ServiceResetFailed{
				ServiceResetFailed: &wardenv1.ServiceResetFailedRequest{Unit: "nginx.service"}}}
			return ef.seal(b)
		}},
		{name: "validator refuses", want: rcParams,
			arm: func(ef *execFix) { ef.restart.refuse(errors.New("unit not in inventory")) },
			raw: func(ef *execFix) []byte { return ef.seal(ef.srRestart()) }},
		{name: "autonomy above manifest ceiling", want: rcPolicy, raw: func(ef *execFix) []byte {
			b := ef.srRestart()
			b.PolicyDecision.AutonomyLevel = lvL2 // catalog L2, manifest L1
			return ef.seal(b)
		}},
		{name: "autonomy above catalog ceiling", want: rcPolicy, raw: func(ef *execFix) []byte {
			b := ef.dcClean()
			b.PolicyDecision.AutonomyLevel = lvL3 // catalog L2, manifest L2
			return ef.seal(b)
		}},
		{name: "no manifest", noManifest: true, want: rcManifest, raw: func(ef *execFix) []byte { return ef.seal(ef.srRestart()) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ef := newExecFix(t)
			var s *Service
			if c.noManifest {
				s = ef.service()
			} else {
				s = ef.start(fakeNow-10, c.manifest)
			}
			if c.arm != nil {
				c.arm(ef)
			}
			o := ef.exec(s, c.raw(ef))
			wantRejected(t, o, c.want)
			if n := ef.runs(); n != 0 {
				t.Fatalf("a primitive ran %d times for a rejected envelope", n)
			}
			ef.wantStoreEmpty()
		})
	}
	t.Run("accepted at both ceilings", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		wantExecuted(t, ef.send(s, ef.srRestart()), psSucceeded) // L1 = manifest ceiling
		wantExecuted(t, ef.send(s, ef.dcClean()), psSucceeded)   // L2 = both ceilings
		b := ef.srRestart()
		b.PolicyDecision.AutonomyLevel = lvL0
		wantExecuted(t, ef.send(s, b), psSucceeded)
	})
}

func TestExecuteTimeBoundaries(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)
	mk := func(created, expires int64) *wardenv1.EnvelopeBody {
		b := ef.srStatus()
		b.CreatedAt, b.ExpiresAt = created, expires
		return b
	}
	wantRejected(t, ef.send(s, mk(fakeNow-500, fakeNow-61)), rcExpired) // now = expires + 61
	wantExecuted(t, ef.send(s, mk(fakeNow-500, fakeNow-60)), psSucceeded)
	wantRejected(t, ef.send(s, mk(fakeNow+61, fakeNow+300)), rcNotYetValid)
	wantExecuted(t, ef.send(s, mk(fakeNow+60, fakeNow+300)), psSucceeded)
	if n := ef.stat.runs.Load(); n != 2 {
		t.Fatalf("status ran %d times, want 2", n)
	}
}

// TestExecuteEarlyAndBinding: what each pre-signature result carries (R32,
// R37) and the length-only Early replies.
func TestExecuteEarlyAndBinding(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)

	t.Run("oversized", func(t *testing.T) {
		out, err := s.Early(ipcserver.PeerAgent, ipcserver.TypeExecute, ipcserver.EarlyOversized, 16385)
		if err != nil {
			t.Fatalf("Early: %v", err)
		}
		o := ef.decodeExec(out)
		wantRejected(t, o, rcOversized)
		b := o.body
		if len(b.GetEnvelopeSha256()) != 0 || len(b.GetBodySha256()) != 0 || b.GetActionId() != "" {
			t.Fatal("OVERSIZED carries a hash or an action id: nothing was read")
		}
		if b.GetReceivedLength() != 16385 {
			t.Fatalf("received_length %d", b.GetReceivedLength())
		}
	})
	t.Run("zero length", func(t *testing.T) {
		out, err := s.Early(ipcserver.PeerAgent, ipcserver.TypeExecute, ipcserver.EarlyMalformed, 0)
		if err != nil {
			t.Fatalf("Early: %v", err)
		}
		o := ef.decodeExec(out)
		wantRejected(t, o, rcMalformed)
		if !bytes.Equal(o.body.GetEnvelopeSha256(), sha(nil)) || len(o.body.GetBodySha256()) != 0 || o.body.GetActionId() != "" {
			t.Fatal("MALFORMED at length 0: envelope_sha256 must be SHA-256 of zero bytes, no body hash, no action id")
		}
	})
	t.Run("max envelope length passes check 1", func(t *testing.T) {
		b := ef.srStatus()
		raw := ef.seal(b)
		if len(raw) > 16384 {
			t.Fatal("fixture envelope too large")
		}
		o := ef.exec(s, raw)
		if o.body.GetRejectionCode() == rcOversized {
			t.Fatal("an envelope within MAX_ENVELOPE_BYTES rejected OVERSIZED")
		}
	})

	mkBody := func(mut func(*wardenv1.EnvelopeBody)) []byte {
		b := ef.srRestart()
		mut(b)
		return detMarshal(t, b)
	}
	cases := []struct {
		name   string
		body   []byte
		raw    func([]byte) []byte
		want   rcode
		hasID  bool
		bodyOK bool
	}{
		{"malformed", nil, func([]byte) []byte { return []byte{0xff, 0xff} }, rcMalformed, false, false},
		{"bad signature", mkBody(func(*wardenv1.EnvelopeBody) {}), func(body []byte) []byte {
			return detMarshal(t, &wardenv1.SignedEnvelope{KeyId: sha(ef.env.pub), Body: body, Signature: make([]byte, 64)})
		}, rcBadSignature, false, true},
		{"body invalid", mkBody(func(b *wardenv1.EnvelopeBody) { b.ActionId = strings.ToUpper(b.ActionId) }), nil, rcBodyInvalid, false, true},
		{"format version 2", mkBody(func(b *wardenv1.EnvelopeBody) { b.FormatVersion = 2 }), nil, rcFormat, true, true},
		{"wrong host", mkBody(func(b *wardenv1.EnvelopeBody) { b.TargetServerId = serverB }), nil, rcWrongHost, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := sealEnvelopeWith(t, ef.env, c.body)
			if c.raw != nil {
				raw = c.raw(c.body)
			}
			o := ef.exec(s, raw)
			wantRejected(t, o, c.want)
			if c.bodyOK != (len(o.body.GetBodySha256()) == 32) || c.bodyOK && !bytes.Equal(o.body.GetBodySha256(), sha(c.body)) {
				t.Fatalf("body_sha256 %x, want present=%v", o.body.GetBodySha256(), c.bodyOK)
			}
			if c.hasID != (o.body.GetActionId() != "") {
				t.Fatalf("action_id %q, want present=%v", o.body.GetActionId(), c.hasID)
			}
		})
	}
}

func TestExecuteReplayAndKeyReuse(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)
	b1 := ef.srRestart()
	raw1 := ef.seal(b1)
	wantExecuted(t, ef.exec(s, raw1), psSucceeded)

	t.Run("exact replay", func(t *testing.T) {
		o := ef.exec(s, raw1)
		wantRejected(t, o, rcReplayed)
		if o.body.GetStoredState() != stSucceeded || o.body.GetStoredPrimitiveStatus() != psSucceeded || o.body.StoredActionId != nil {
			t.Fatalf("stored fields %v %v %v", o.body.GetStoredState(), o.body.GetStoredPrimitiveStatus(), o.body.StoredActionId)
		}
		if o.body.GetActionId() != b1.GetActionId() {
			t.Fatal("REPLAYED result does not name the action")
		}
	})
	t.Run("re-signed with new action id, same key", func(t *testing.T) {
		b2 := proto.Clone(b1).(*wardenv1.EnvelopeBody)
		b2.ActionId, _, b2.EnvelopeCounter = ef.next()
		o := ef.send(s, b2)
		wantRejected(t, o, rcKeyReused)
		if o.body.StoredActionId == nil || o.body.GetStoredActionId() != b1.GetActionId() {
			t.Fatalf("stored_action_id %v, want %s", o.body.StoredActionId, b1.GetActionId())
		}
		if o.body.GetStoredState() != stSucceeded || o.body.GetStoredPrimitiveStatus() != psSucceeded {
			t.Fatalf("stored %v %v", o.body.GetStoredState(), o.body.GetStoredPrimitiveStatus())
		}
		if _, err := os.Lstat(filepath.Join(ef.byAction(), hexName(b2.GetActionId()))); err == nil {
			t.Fatal("IDEMPOTENCY_KEY_REUSED recorded the new action id")
		}
	})
	t.Run("re-sealed from the same body is still a replay", func(t *testing.T) {
		o := ef.send(s, b1)
		wantRejected(t, o, rcReplayed)
	})
	t.Run("after restart", func(t *testing.T) {
		s.Close()
		s2 := ef.service()
		wantRejected(t, ef.exec(s2, raw1), rcReplayed)
		s = s2
	})
	if n := ef.restart.runs.Load(); n != 1 {
		t.Fatalf("restart ran %d times, want exactly 1", n)
	}

	t.Run("key record disagrees: outcome unknown", func(t *testing.T) {
		k := ef.keyRecord(b1.GetIdempotencyKey())
		k.State, k.PrimitiveStatus, k.PrimitiveErrorCode = stStarted, 0, 0 // crash between the two rewrites
		ef.putKeyRecord(b1.GetIdempotencyKey(), k)
		o := ef.exec(s, raw1)
		wantRejected(t, o, rcReplayed)
		if o.body.GetStoredState() != stSucceeded || o.body.GetStoredPrimitiveStatus() != 0 || o.body.GetStoredPrimitiveErrorCode() != 0 {
			t.Fatalf("stored %v %v %v, want only the ActionRecord state", o.body.GetStoredState(), o.body.GetStoredPrimitiveStatus(), o.body.GetStoredPrimitiveErrorCode())
		}
	})
	t.Run("key record names another action: outcome unknown", func(t *testing.T) {
		k := ef.keyRecord(b1.GetIdempotencyKey())
		k.State, k.PrimitiveStatus = stSucceeded, psSucceeded
		k.ActionId = "01920f3e-7c4a-7b2d-8e5f-ffffffffffff"
		ef.putKeyRecord(b1.GetIdempotencyKey(), k)
		o := ef.exec(s, raw1)
		wantRejected(t, o, rcReplayed)
		if o.body.GetStoredState() != stSucceeded || o.body.GetStoredPrimitiveStatus() != 0 {
			t.Fatalf("stored %v %v, want only stored_state", o.body.GetStoredState(), o.body.GetStoredPrimitiveStatus())
		}
	})
	t.Run("unreadable by-action record", func(t *testing.T) {
		writeMode(t, filepath.Join(ef.byAction(), hexName(b1.GetActionId())), []byte("garbage"), 0o600)
		o := ef.exec(s, raw1)
		wantRejected(t, o, rcReplayed)
		if o.body.GetStoredState() != 0 || o.body.GetStoredPrimitiveStatus() != 0 || o.body.GetStoredPrimitiveErrorCode() != 0 || o.body.StoredActionId != nil {
			t.Fatal("unreadable record reported stored fields")
		}
	})
	t.Run("unreadable by-key record", func(t *testing.T) {
		writeMode(t, filepath.Join(ef.byKey(), hexName(b1.GetIdempotencyKey())), []byte("garbage"), 0o600)
		b3 := proto.Clone(b1).(*wardenv1.EnvelopeBody)
		b3.ActionId, _, b3.EnvelopeCounter = ef.next()
		o := ef.send(s, b3)
		wantRejected(t, o, rcKeyReused)
		if o.body.GetStoredState() != 0 || o.body.GetStoredPrimitiveStatus() != 0 || o.body.StoredActionId != nil {
			t.Fatal("unreadable key record reported stored fields")
		}
	})
	t.Run("by-key record mode 0644 is used, never absent", func(t *testing.T) {
		b4 := ef.srStatus()
		k := &wardenv1.KeyRecord{FormatVersion: 1, ActionId: "01920f3e-7c4a-7b2d-8e5f-eeeeeeeeeeee", BodySha256: h32(9),
			ExpiresAt: fakeNow + 300, State: stSucceeded, PrimitiveStatus: psSucceeded}
		writeMode(t, filepath.Join(ef.byKey(), hexName(b4.GetIdempotencyKey())), detMarshal(t, k), 0o644)
		wantRejected(t, ef.send(s, b4), rcKeyReused)
	})
	t.Run("by-action record is a symlink: store unavailable", func(t *testing.T) {
		b5 := ef.srStatus()
		target := filepath.Join(ef.top, "planted")
		writeMode(t, target, nil, 0o600)
		if err := os.Symlink(target, filepath.Join(ef.byAction(), hexName(b5.GetActionId()))); err != nil {
			t.Fatal(err)
		}
		wantRejected(t, ef.send(s, b5), rcStoreUnavail)
	})
	if n := ef.runs(); n != 1 {
		t.Fatalf("primitives ran %d times in total, want 1", n)
	}
}

func TestExecuteManifestRequired(t *testing.T) {
	t.Run("no manifest", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.service()
		wantRejected(t, ef.send(s, ef.srStatus()), rcManifest)
		ef.wantStoreEmpty()
	})
	t.Run("recovery pending", func(t *testing.T) {
		fx, _ := pendingFix(t)
		ef := withExec(fx)
		s := ef.service()
		wantRejected(t, ef.send(s, ef.srStatus()), rcManifest)
		if ef.runs() != 0 {
			t.Fatal("primitive ran")
		}
		ef.wantStoreEmpty()
	})
	t.Run("manifest key expired at use time", func(t *testing.T) {
		ef := newExecFix(t)
		kb := ef.keysetBody(1)
		for _, k := range kb.GetKeys() {
			if k.GetRole() == wardenv1.KeyRole_KEY_ROLE_MANIFEST {
				k.NotAfter = fakeNow + 100
			}
		}
		ef.keyset = ef.sealKeyset(kb)
		ks, err := trustdoc.VerifyKeyset(ef.keyset, ef.root.pub)
		if err != nil {
			t.Fatal(err)
		}
		ef.ks = ks
		writeMode(t, ef.paths.Keyset, ef.keyset, 0o600)
		ef.writeTrust(ef.installerState())
		s := ef.start(fakeNow-10, nil)
		wantExecuted(t, ef.send(s, ef.srStatus()), psSucceeded)
		ef.set(fakeNow + 101) // manifest key expired; envelope key valid until fakeNow+1000
		wantRejected(t, ef.send(s, ef.srStatus()), rcManifest)
		if n := ef.stat.runs.Load(); n != 1 {
			t.Fatalf("status ran %d times, want 1", n)
		}
	})
}

func TestExecuteCreatedBeforeRecovery(t *testing.T) {
	ef := newExecFix(t)
	raw7 := ef.manifest(7, recTime-3600, nil)
	writeMode(t, ef.paths.Manifest, raw7, 0o600)
	floor := fakeNow - 100
	ts := ef.installerState()
	ts.Manifest = known(7, ef.manifestHash(raw7))
	ts.RecoveryState, ts.RecoveryId, ts.RecoveryTime = recCleared, recoveryID(), recTime
	ts.FloorState, ts.RecoveryFloor = floorRec, floor
	ef.writeTrust(ts)
	s := ef.service()
	b := ef.srStatus()
	b.CreatedAt, b.ExpiresAt = floor-1, floor+400
	wantRejected(t, ef.send(s, b), rcBeforeRecov)
	ef.wantStoreEmpty()
	b = ef.srStatus()
	b.CreatedAt, b.ExpiresAt = floor, floor+400
	wantExecuted(t, ef.send(s, b), psSucceeded)
}

func TestExecuteStoreUnavailable(t *testing.T) {
	cases := []struct {
		name   string
		break_ func(*execFix)
	}{
		{"envelopes missing", func(ef *execFix) { _ = os.RemoveAll(ef.paths.Store) }},
		{"by-key missing", func(ef *execFix) { _ = os.RemoveAll(ef.byKey()) }},
		{"by-action mode 0755", func(ef *execFix) { _ = os.Chmod(ef.byAction(), 0o755) }}, // #nosec G302 -- a wrong mode on purpose, or restoring it
		{"watermark missing", func(ef *execFix) { _ = os.Remove(ef.wmPath()) }},
		{"watermark corrupt", func(ef *execFix) { writeMode(ef.t, ef.wmPath(), []byte{0x08, 0x01}, 0o600) }},
		{"watermark empty", func(ef *execFix) { writeMode(ef.t, ef.wmPath(), nil, 0o600) }},
		{"watermark 0644", func(ef *execFix) { _ = os.Chmod(ef.wmPath(), 0o644) }}, // #nosec G302 -- a wrong mode on purpose, or restoring it
		{"envelopes is a symlink", func(ef *execFix) {
			real := filepath.Join(ef.top, "real-envelopes")
			if err := os.Rename(ef.paths.Store, real); err != nil {
				ef.t.Fatal(err)
			}
			if err := os.Symlink(real, ef.paths.Store); err != nil {
				ef.t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ef := newExecFix(t)
			c.break_(ef)
			t.Cleanup(func() { _ = os.Chmod(ef.byAction(), 0o700) }) // #nosec G302 -- a wrong mode on purpose, or restoring it
			s := ef.start(fakeNow-10, nil)
			wantRejected(t, ef.send(s, ef.srStatus()), rcStoreUnavail)
			if ef.runs() != 0 {
				t.Fatal("primitive ran with the store unavailable")
			}
			if _, err := os.Lstat(ef.paths.Store); c.name == "envelopes missing" && err == nil {
				t.Fatal("the executor created the store on the fly")
			}
		})
	}
	t.Run("store removed while running", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		wantExecuted(t, ef.send(s, ef.srStatus()), psSucceeded)
		if err := os.Rename(ef.wmPath(), ef.wmPath()+"-gone"); err != nil {
			t.Fatal(err)
		}
		wantRejected(t, ef.send(s, ef.srStatus()), rcStoreUnavail)
	})
	t.Run("write failure while recording", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("permission-denied injection needs a non-root test user")
		}
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		if err := os.Chmod(ef.byKey(), 0o500); err != nil { // #nosec G302 -- a wrong mode on purpose, or restoring it
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ef.byKey(), 0o700) }) // #nosec G302 -- a wrong mode on purpose, or restoring it
		b := ef.srRestart()
		wantRejected(t, ef.send(s, b), rcStoreUnavail)
		if ef.runs() != 0 {
			t.Fatal("primitive ran although recording failed (R23)")
		}
		// The by-action record reached its name and stays: a retry is a replay.
		_ = os.Chmod(ef.byKey(), 0o700) // #nosec G302 -- a wrong mode on purpose, or restoring it
		wantRejected(t, ef.send(s, b), rcReplayed)
	})
}

func TestExecuteClockRollback(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)
	ef.set(fakeNow + 200)
	wantExecuted(t, ef.send(s, ef.srStatus()), psSucceeded) // watermark = fakeNow + 190
	w := fakeNow + 190
	ef.set(w - 61)
	wantRejected(t, ef.send(s, ef.srStatus()), rcRollback)
	ef.set(w - 60)
	wantExecuted(t, ef.send(s, ef.srStatus()), psSucceeded)
	if wm := ef.watermark(); wm.GetCreatedAt() != w {
		t.Fatalf("watermark created_at %d, want %d (never lowered)", wm.GetCreatedAt(), w)
	}
	if n := ef.stat.runs.Load(); n != 2 {
		t.Fatalf("status ran %d times, want 2", n)
	}
}

// TestExecuteWatermarkExpired is check 23a.
func TestExecuteWatermarkExpired(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)
	e1 := ef.srStatus()
	e1.CreatedAt, e1.ExpiresAt = fakeNow-500, fakeNow+50
	raw1 := ef.seal(e1)
	e3 := ef.srStatus()
	e3.CreatedAt, e3.ExpiresAt = fakeNow-300, fakeNow+51 // expires + 60 = the watermark below

	ef.set(fakeNow + 120)
	e2 := ef.srStatus()
	e2.CreatedAt, e2.ExpiresAt = fakeNow+111, fakeNow+400
	wantExecuted(t, ef.send(s, e2), psSucceeded) // watermark = fakeNow + 111

	ef.set(fakeNow + 60) // e1 passes check 10 (now <= expires+60) and check 23
	wantRejected(t, ef.exec(s, raw1), rcExpired)
	wantExecuted(t, ef.send(s, e3), psSucceeded)
	if n := ef.stat.runs.Load(); n != 2 {
		t.Fatalf("status ran %d times, want 2", n)
	}
}

func TestExecuteSuccessRecordsAndBinding(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)
	ef.set(fakeNow + 5)
	b := ef.dcClean()
	body := detMarshal(t, b)
	raw := sealEnvelopeWith(t, ef.env, body)
	o := ef.exec(s, raw)
	wantExecuted(t, o, psSucceeded)

	t.Run("signed body", func(t *testing.T) {
		r := o.body
		if !bytes.Equal(r.GetBodySha256(), sha(body)) || r.GetActionId() != b.GetActionId() {
			t.Fatalf("body_sha256 / action_id not bound: %x %q", r.GetBodySha256(), r.GetActionId())
		}
		if r.GetResultSequence() < 1 {
			t.Fatal("result_sequence missing on the agent socket")
		}
		if r.GetPrimitiveErrorCode() != 0 || r.GetStoredState() != 0 {
			t.Fatal("unexpected fields on a success")
		}
	})
	t.Run("typed result travels unsigned beside it", func(t *testing.T) {
		if o.prim == nil || o.prim.GetStatus() != psSucceeded || !proto.Equal(o.prim.GetResult(), typedResult()) {
			t.Fatalf("primitive_result %v", o.prim)
		}
		tr := detMarshal(t, typedResult())
		if bytes.Contains(o.signedBody, tr) || bytes.Contains(o.signedBody, detMarshal(t, typedResult().GetFileDeleteByAge())) {
			t.Fatal("the typed result is inside the signed body (R33)")
		}
		var probe wardenv1.ExecutorResultBody
		if err := proto.Unmarshal(o.signedBody, &probe); err != nil || len(probe.ProtoReflect().GetUnknown()) != 0 {
			t.Fatal("signed body carries unknown fields")
		}
	})
	t.Run("records", func(t *testing.T) {
		a := ef.actionRecord(b.GetActionId())
		want := &wardenv1.ActionRecord{
			FormatVersion: 1, IdempotencyKeySha256: sha([]byte(b.GetIdempotencyKey())), BodySha256: sha(body),
			ExpiresAt: b.GetExpiresAt(), State: stSucceeded, PlaybookId: "disk-cleanup", PrimitiveClass: clsAct, RecordedAt: fakeNow + 5,
		}
		if !proto.Equal(a, want) {
			t.Fatalf("ActionRecord %v, want %v", a, want)
		}
		k := ef.keyRecord(b.GetIdempotencyKey())
		wantK := &wardenv1.KeyRecord{FormatVersion: 1, ActionId: b.GetActionId(), BodySha256: sha(body), ExpiresAt: b.GetExpiresAt(),
			State: stSucceeded, PrimitiveStatus: psSucceeded}
		if !proto.Equal(k, wantK) {
			t.Fatalf("KeyRecord %v, want %v", k, wantK)
		}
		w := ef.watermark()
		wantW := &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wardenv1.WatermarkState_WATERMARK_STATE_ADVANCED,
			CreatedAt: b.GetCreatedAt(), EnvelopeCounter: b.GetEnvelopeCounter()}
		if !proto.Equal(w, wantW) {
			t.Fatalf("watermark %v, want %v", w, wantW)
		}
		for _, d := range []string{ef.byAction(), ef.byKey(), ef.paths.Store} {
			for _, n := range ef.names(d) {
				if strings.HasSuffix(n, ".tmp") {
					t.Fatalf("temp file %s left", n)
				}
			}
		}
	})
	t.Run("root socket has no result_sequence", func(t *testing.T) {
		before := ef.status(s).GetResultSequence()
		o := ef.execOn(s, ipcserver.PeerRoot, ef.seal(ef.dcCheck()))
		wantExecuted(t, o, psSucceeded)
		if o.body.GetResultSequence() != 0 {
			t.Fatalf("root-socket result carries result_sequence %d", o.body.GetResultSequence())
		}
		if after := ef.status(s).GetResultSequence(); after != before+1 {
			t.Fatalf("root-socket EXECUTE advanced the sequence: %d -> %d", before, after)
		}
	})
	t.Run("sequence increases on the agent socket, rejections included", func(t *testing.T) {
		o1 := ef.send(s, ef.srStatus())
		o2 := ef.exec(s, []byte{0xff})
		o3 := ef.send(s, ef.srStatus())
		if o1.body.GetResultSequence() >= o2.body.GetResultSequence() || o2.body.GetResultSequence()+1 != o3.body.GetResultSequence() {
			t.Fatalf("sequences %d %d %d", o1.body.GetResultSequence(), o2.body.GetResultSequence(), o3.body.GetResultSequence())
		}
	})
}

func TestExecuteOutcomes(t *testing.T) {
	cases := []struct {
		name      string
		st        wardenv1.PrimitiveStatus
		code      wardenv1.PrimitiveErrorCode
		typed     bool
		stored    wardenv1.StoredState
		primShown bool
	}{
		{"no change", psNoChange, 0, true, stSucceeded, true},
		{"failed io", psFailed, ecIO, false, stFailed, false},
		{"failed io with a stray typed result", psFailed, ecIO, true, stFailed, false},
		{"failed partial", psFailed, ecPartial, true, stFailed, true},
		{"timed out", psTimedOut, 0, false, stFailed, false},
		{"timed out with a stray typed result", psTimedOut, 0, true, stFailed, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ef := newExecFix(t)
			s := ef.start(fakeNow-10, nil)
			ef.clean.set(c.st, c.code, c.typed)
			b := ef.dcClean()
			o := ef.send(s, b)
			wantExecuted(t, o, c.st)
			if o.body.GetPrimitiveErrorCode() != c.code {
				t.Fatalf("primitive_error_code %v, want %v", o.body.GetPrimitiveErrorCode(), c.code)
			}
			if (o.prim != nil) != c.primShown {
				t.Fatalf("primitive_result present=%v, want %v", o.prim != nil, c.primShown)
			}
			if a := ef.actionRecord(b.GetActionId()); a.GetState() != c.stored {
				t.Fatalf("ActionRecord state %v, want %v", a.GetState(), c.stored)
			}
			k := ef.keyRecord(b.GetIdempotencyKey())
			if k.GetState() != c.stored || k.GetPrimitiveStatus() != c.st || k.GetPrimitiveErrorCode() != c.code {
				t.Fatalf("KeyRecord %v", k)
			}
			o2 := ef.send(s, b)
			wantRejected(t, o2, rcReplayed)
			if o2.body.GetStoredState() != c.stored || o2.body.GetStoredPrimitiveStatus() != c.st || o2.body.GetStoredPrimitiveErrorCode() != c.code {
				t.Fatalf("REPLAYED stored fields %v %v %v", o2.body.GetStoredState(), o2.body.GetStoredPrimitiveStatus(), o2.body.GetStoredPrimitiveErrorCode())
			}
		})
	}
}

func TestExecuteWatermarkAdvance(t *testing.T) {
	ef := newExecFix(t)
	s := ef.start(fakeNow-10, nil)
	b1 := ef.srStatus()
	b1.EnvelopeCounter, b1.CreatedAt = 50, fakeNow-20
	ef.accept(s, b1)
	b2 := ef.srStatus()
	b2.EnvelopeCounter, b2.CreatedAt = 7, fakeNow-5 // a lower counter decides nothing (R23a)
	ef.accept(s, b2)
	b3 := ef.srStatus()
	b3.EnvelopeCounter, b3.CreatedAt = 9_223_372_036_854_775_807, fakeNow-30
	ef.accept(s, b3)
	w := ef.watermark()
	if w.GetWatermarkState() != wardenv1.WatermarkState_WATERMARK_STATE_ADVANCED || w.GetCreatedAt() != fakeNow-5 || w.GetEnvelopeCounter() != 9_223_372_036_854_775_807 {
		t.Fatalf("watermark %v, want ADVANCED created_at %d counter 2^63-1", w, fakeNow-5)
	}
	if st := ef.status(s); st.GetHighestEnvelopeCounter() != 9_223_372_036_854_775_807 {
		t.Fatalf("status envelope_counter %d", st.GetHighestEnvelopeCounter())
	}
}

func TestExecuteFreeze(t *testing.T) {
	t.Run("three act failures freeze", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		ef.restart.set(psFailed, ecIO, false)
		for i := range 3 {
			ef.set(fakeNow + int64(i))
			wantExecuted(t, ef.send(s, ef.srRestart()), psFailed)
		}
		ts := ef.readTrust()
		if len(ts.GetFrozen()) != 1 || ts.GetFrozen()[0].GetPlaybookId() != "service-recover" || ts.GetFrozen()[0].GetFrozenAt() != fakeNow+2 {
			t.Fatalf("frozen %v, want service-recover at %d", ts.GetFrozen(), fakeNow+2)
		}
		wantRejected(t, ef.send(s, ef.srStatus()), rcFrozen)
		wantRejected(t, ef.send(s, ef.srRestart()), rcFrozen)
		wantExecuted(t, ef.send(s, ef.dcCheck()), psSucceeded) // other playbooks unaffected
		s.Close()
		s2 := ef.service()
		wantRejected(t, ef.send(s2, ef.srStatus()), rcFrozen)
		if n := ef.restart.runs.Load(); n != 3 {
			t.Fatalf("restart ran %d times", n)
		}
	})
	t.Run("timeouts count as failures", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		ef.restart.set(psTimedOut, 0, false)
		for range 3 {
			ef.send(s, ef.srRestart())
		}
		if got := frozenIDs(ef.readTrust()); len(got) != 1 {
			t.Fatalf("frozen %v after three timeouts", got)
		}
	})
	t.Run("read failures do not count", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		ef.stat.set(psFailed, ecIO, false)
		for range 4 {
			ef.send(s, ef.srStatus())
		}
		if got := frozenIDs(ef.readTrust()); len(got) != 0 {
			t.Fatalf("frozen %v after read failures", got)
		}
	})
	t.Run("a success between resets", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		for _, st := range []wardenv1.PrimitiveStatus{psFailed, psFailed, psNoChange, psFailed, psFailed} {
			ef.clean.set(st, map[bool]wardenv1.PrimitiveErrorCode{true: ecIO}[st == psFailed], st != psFailed)
			wantExecuted(t, ef.send(s, ef.dcClean()), st)
		}
		if got := frozenIDs(ef.readTrust()); len(got) != 0 {
			t.Fatalf("frozen %v; a success in between resets the count", got)
		}
		wantExecuted(t, ef.send(s, ef.dcCheck()), psSucceeded)
	})
	t.Run("records before unfrozen_at do not count", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		ef.clean.set(psFailed, ecIO, false)
		ef.send(s, ef.dcClean())
		ef.send(s, ef.dcClean())
		ts := ef.readTrust()
		ts.Unfrozen = []*wardenv1.UnfrozenPlaybook{{PlaybookId: "disk-cleanup", UnfrozenAt: fakeNow + 1}}
		ef.writeTrust(ts)
		s.Reload()
		ef.set(fakeNow + 5)
		ef.send(s, ef.dcClean())
		if got := frozenIDs(ef.readTrust()); len(got) != 0 {
			t.Fatalf("frozen %v: failures before unfrozen_at were counted", got)
		}
		ef.send(s, ef.dcClean())
		if got := frozenIDs(ef.readTrust()); len(got) != 0 {
			t.Fatalf("frozen after two counted failures: %v", got)
		}
		ef.send(s, ef.dcClean())
		if got := frozenIDs(ef.readTrust()); len(got) != 1 || got[0] != "disk-cleanup" {
			t.Fatalf("frozen %v after three failures since unfrozen_at", got)
		}
	})
	t.Run("already frozen rejects read and act", func(t *testing.T) {
		ef := newExecFix(t)
		ts := ef.installerState()
		ts.Frozen = []*wardenv1.FrozenPlaybook{{PlaybookId: "service-recover", FrozenAt: fakeNow - 50}}
		ef.writeTrust(ts)
		s := ef.start(fakeNow-10, nil)
		wantRejected(t, ef.send(s, ef.srStatus()), rcFrozen)
		wantRejected(t, ef.send(s, ef.srRestart()), rcFrozen)
		if ef.runs() != 0 {
			t.Fatal("primitive ran for a frozen playbook")
		}
		ef.wantStoreEmpty()
	})
}

func TestExecuteRateLimit(t *testing.T) {
	t.Run("catalog default 3", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		for range 3 {
			ef.accept(s, ef.srRestart())
		}
		wantRejected(t, ef.send(s, ef.srRestart()), rcRateLimited)
		ef.accept(s, ef.srStatus()) // read steps are never limited
		if n := ef.restart.runs.Load(); n != 3 {
			t.Fatalf("restart ran %d times", n)
		}
	})
	t.Run("catalog limit when the manifest sets none", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, func(m *wardenv1.ManifestBody) { m.Playbooks[0].MaxActStepsPerHour = nil })
		for range 10 {
			ef.accept(s, ef.dcClean())
		}
		wantRejected(t, ef.send(s, ef.dcClean()), rcRateLimited)
	})
	t.Run("lower manifest limit wins", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil) // manifest 5, catalog 10
		for range 5 {
			ef.accept(s, ef.dcClean())
		}
		wantRejected(t, ef.send(s, ef.dcClean()), rcRateLimited)
		ef.accept(s, ef.dcCheck())
	})
	t.Run("records of any state count", func(t *testing.T) {
		ef := newExecFix(t)
		s := ef.start(fakeNow-10, nil)
		ef.restart.set(psNoChange, 0, true)
		ef.accept(s, ef.srRestart())
		ef.restart.set(psFailed, ecIO, false)
		ef.send(s, ef.srRestart())
		ef.restart.set(psSucceeded, 0, true)
		ef.accept(s, ef.srRestart())
		wantRejected(t, ef.send(s, ef.srRestart()), rcRateLimited)
	})
}

// TestExecuteStoreFull fills by-action with junk entries (each counts,
// R26, §4.4.5) instead of using a seam the skeleton does not have.
func TestExecuteStoreFull(t *testing.T) {
	if testing.Short() {
		t.Skip("writes 100,000 files")
	}
	ef := newExecFix(t)
	fillStrays(t, ef.byAction(), 100_000-1)
	s := ef.start(fakeNow-10, nil)
	ef.accept(s, ef.srStatus()) // count reaches MAX_RECORDS
	b := ef.srStatus()
	wantRejected(t, ef.send(s, b), rcStoreFull)
	if _, err := os.Lstat(filepath.Join(ef.byAction(), hexName(b.GetActionId()))); err == nil {
		t.Fatal("STORE_FULL recorded the action")
	}
	if n := len(ef.names(ef.byAction())); n != 100_000 {
		t.Fatalf("by-action holds %d entries: a record was evicted or added", n)
	}
	if ef.stat.runs.Load() != 1 {
		t.Fatal("primitive ran for a STORE_FULL envelope")
	}
}

// TestTrustStateListLimit: OQ30. Not parallel: it replaces slog's default.
func TestTrustStateListLimit(t *testing.T) {
	pb := func(i int) string { return fmt.Sprintf("pb-%03d", i) }
	wantFailClosed := func(t *testing.T, ef *execFix, s *Service) {
		t.Helper()
		if st := ef.status(s); st.GetTrustState() != tsRepair {
			t.Fatalf("trust state %v, want NEEDS_REPAIR", st.GetTrustState())
		}
		before := ef.runs()
		o := ef.send(s, ef.dcCheck())
		wantRejected(t, o, rcUnknownKey) // as for an unavailable trust state (check 3)
		if ef.runs() != before {
			t.Fatal("a primitive ran in fail-closed mode")
		}
	}

	t.Run("freeze would be the 65th frozen entry", func(t *testing.T) {
		logs := captureLogs(t)
		ef := newExecFix(t)
		ts := ef.installerState()
		ts.Frozen = manyFrozen(64)
		ef.writeTrust(ts)
		s := ef.start(fakeNow-10, nil)
		ef.restart.set(psFailed, ecIO, false)
		for range 3 {
			ef.send(s, ef.srRestart())
		}
		got := ef.readTrust()
		if len(got.GetFrozen()) != 64 || slicesContains(frozenIDs(got), "service-recover") {
			t.Fatalf("frozen list written with %d entries", len(got.GetFrozen()))
		}
		for i, f := range got.GetFrozen() {
			if f.GetPlaybookId() != pb(i) {
				t.Fatalf("an existing freeze was dropped or replaced: %v", got.GetFrozen())
			}
		}
		wantFailClosed(t, ef, s)
		if !anyWarn(logs()) {
			t.Fatal("no WARN line for the list limit")
		}
	})
	t.Run("unfreeze would be the 65th unfrozen entry", func(t *testing.T) {
		logs := captureLogs(t)
		ef := newExecFix(t)
		ts := ef.installerState()
		ts.Frozen = []*wardenv1.FrozenPlaybook{{PlaybookId: "disk-cleanup", FrozenAt: fakeNow - 100}}
		for i := range 64 {
			ts.Unfrozen = append(ts.Unfrozen, &wardenv1.UnfrozenPlaybook{PlaybookId: pb(i), UnfrozenAt: fakeNow - 500})
		}
		ef.writeTrust(ts)
		s := ef.service()
		ef.install(s, ef.manifest(1, fakeNow-10, func(m *wardenv1.ManifestBody) { m.Unfreeze = []string{"disk-cleanup"} }))
		got := ef.readTrust()
		if len(got.GetUnfrozen()) != 64 || len(got.GetFrozen()) != 1 {
			t.Fatalf("list limit broken: frozen %d unfrozen %d", len(got.GetFrozen()), len(got.GetUnfrozen()))
		}
		wantFailClosed(t, ef, s)
		var warn string
		for _, l := range logs() {
			if l.level == slog.LevelWarn {
				warn += l.text + "\n"
			}
		}
		if warn == "" {
			t.Fatal("no WARN line for the list limit")
		}
		for i := range 64 {
			if !strings.Contains(warn, pb(i)) {
				t.Fatalf("WARN line does not name unfrozen playbook %s: %q", pb(i), warn)
			}
		}
	})
}

func anyWarn(ls []logLine) bool {
	for _, l := range ls {
		if l.level == slog.LevelWarn {
			return true
		}
	}
	return false
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
