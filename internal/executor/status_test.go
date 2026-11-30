//go:build wardentest

package executor

// STATUS (issue #76; executor-ipc R19–R25, R31, R35, R36, R36a, §4.7,
// §4.9 as amended for M2).

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
)

// R36: the status signature is bound to its own domain; it must not
// verify as a trust-document result (or any other kind).
func TestStatusSignatureDomain(t *testing.T) {
	fx := newTrustFix(t)
	s := fx.service()
	_, r := fx.statusOn(s, fx.st, ipcserver.PeerAgent, nil) // verifies under litStatus
	sd := r.GetSigned()
	if len(r.GetUnsignedBody()) != 0 {
		t.Fatal("unsigned_body sent with a result key")
	}
	for _, d := range []string{litTrustResult, "warden/v1/executor-result\x00", "warden/v1/executor-status"} {
		if ed25519.Verify(fx.st.Key.Public(), append([]byte(d), sd.GetBody()...), sd.GetSignature()) {
			t.Fatalf("status signature verifies under %q", d)
		}
	}
}

func TestStatusChallenge(t *testing.T) {
	fx := newTrustFix(t)
	s := fx.service()
	ch := bytes.Repeat([]byte{0xc4}, 32)
	if b, _ := fx.statusOn(s, fx.st, ipcserver.PeerAgent, ch); !bytes.Equal(b.GetChallenge(), ch) {
		t.Fatalf("challenge %x not echoed", b.GetChallenge())
	}
	if b, _ := fx.statusOn(s, fx.st, ipcserver.PeerAgent, nil); len(b.GetChallenge()) != 0 {
		t.Fatalf("challenge %x present without one sent", b.GetChallenge())
	}
}

// R36a: one per-boot counter for signed bodies built on the agent socket,
// rejections included; root-socket replies carry 0 and do not advance it.
func TestResultSequence(t *testing.T) {
	fx := newTrustFix(t)
	s := fx.service()
	agentStatus := func() uint64 {
		b, _ := fx.statusOn(s, fx.st, ipcserver.PeerAgent, nil)
		return b.GetResultSequence()
	}
	if got := agentStatus(); got != 1 {
		t.Fatalf("first agent reply result_sequence %d, want 1", got)
	}
	bad := fx.manifest(1, fakeNow-10, func(b *wardenv1.ManifestBody) { b.ServerId = serverB })
	if r := fx.install(s, bad); r.GetResult() != resInvalid || r.GetResultSequence() != 2 {
		t.Fatalf("refused install: %v result_sequence %d, want 2", r.GetResult(), r.GetResultSequence())
	}
	if got := agentStatus(); got != 3 {
		t.Fatalf("third agent reply result_sequence %d, want 3", got)
	}
	for range 3 {
		b, _ := fx.statusOn(s, fx.st, ipcserver.PeerRoot, nil)
		if b.GetResultSequence() != 0 {
			t.Fatalf("root-socket reply result_sequence %d, want 0", b.GetResultSequence())
		}
		if !bytes.Equal(b.GetBootId(), fx.st.BootID[:]) {
			t.Fatal("root-socket reply boot_id is not State.BootID")
		}
	}
	if r := fx.install(s, fx.manifest(1, fakeNow-10, nil)); r.GetResultSequence() != 4 {
		t.Fatalf("agent reply after root replies: result_sequence %d, want 4", r.GetResultSequence())
	}
}

// §4.7 as amended for M2: what this PR reports and what it must leave
// absent.
func TestStatusBodyM2(t *testing.T) {
	fx := newTrustFix(t)
	s := fx.service()
	b := fx.status(s)
	switch {
	case b.GetFormatVersion() != 1 || b.GetServerId() != serverA:
		t.Fatalf("format_version %d server_id %q", b.GetFormatVersion(), b.GetServerId())
	case !bytes.Equal(b.GetBootId(), fx.st.BootID[:]):
		t.Fatal("boot_id is not State.BootID")
	case b.GetBinaryVersion() != BinaryVersion || BinaryVersion != "0.0.0-m2":
		t.Fatalf("binary_version %q", b.GetBinaryVersion())
	case b.GetExecutorTime() != fakeNow*1000 || b.GetStartedAt() != fakeNow*1000:
		t.Fatalf("executor_time %d started_at %d, want Unix ms %d", b.GetExecutorTime(), b.GetStartedAt(), fakeNow*1000)
	case b.GetInstalledReleaseVersion() != "" || b.GetInstalledReleaseSequence() != 0:
		t.Fatal("installed release reported without an R60 record")
	case !bytes.Equal(b.GetResultPublicKey(), fx.st.Key.Public()):
		t.Fatal("result_public_key is not the result key")
	case b.GetTrustState() != tsAvailable:
		t.Fatalf("trust_state %v", b.GetTrustState())
	}
	// Root key fingerprint: exactly 32 bytes, SHA-256 of the DER SPKI.
	if fp := b.GetRootKeyFingerprint(); len(fp) != 32 || !bytes.Equal(fp, sha(spkiDER(t, fx.root.pub))) {
		t.Fatalf("root_key_fingerprint %x", fp)
	}
	// Database and store fields are unavailable in M2.
	if b.GetFeatureLevel() != nil {
		t.Fatal("feature_level present in M2")
	}
	if b.GetDatabaseUnavailableReason() != wardenv1.DatabaseUnavailableReason_DATABASE_UNAVAILABLE_REASON_UNSPECIFIED ||
		len(b.GetDbInstances()) != 0 || b.GetDbConditionsSinceStart() || b.GetDbInstancesTruncated() {
		t.Fatal("database fields set in M2")
	}
	if b.GetStoreRecords() != 0 || b.GetStoreUnreadableRecords() != 0 || b.GetHighestEnvelopeCounter() != 0 {
		t.Fatal("store fields set without a store")
	}
	cs := b.GetConditions()
	wantSortedDistinct(t, cs)
	for _, c := range []wardenv1.HealthCondition{hcStore, hcDBFile} {
		if !hasCond(cs, c) {
			t.Fatalf("conditions %v lack %v", cs, c)
		}
	}
	for _, c := range []wardenv1.HealthCondition{hcRecovery, hcLockMissing, hcNeedsRepair, hcNoServerID, hcHashMismatch, hcNoSeed, hcCAUnreadable} {
		if hasCond(cs, c) {
			t.Fatalf("unexpected condition %v on a healthy install", c)
		}
	}
	if b.GetHealthy() {
		t.Fatal("healthy with STORE_UNAVAILABLE (R25)")
	}
	// Installed table and the documents it describes.
	wantInstalledTable(t, b.GetInstalled())
	ksHash, catHash := fx.ks.Hash(), fx.cat.Hash
	for k, want := range map[wardenv1.TrustKind]*wardenv1.InstalledDocument{
		wardenv1.TrustKind_TRUST_KIND_KEYSET:   {SequenceState: seqRecorded, Sequence: 1, HashState: hashKnown, Hash: ksHash[:]},
		wardenv1.TrustKind_TRUST_KIND_CATALOG:  {SequenceState: seqRecorded, Sequence: 1, HashState: hashKnown, Hash: catHash[:]},
		wardenv1.TrustKind_TRUST_KIND_MANIFEST: {SequenceState: seqNone, HashState: hashUnknown},
	} {
		r := row(b.GetInstalled(), k)
		if r.GetSequenceState() != want.SequenceState || r.GetSequence() != want.Sequence ||
			r.GetHashState() != want.HashState || !bytes.Equal(r.GetHash(), want.Hash) {
			t.Fatalf("installed %v: %v", k, r)
		}
		if k != wardenv1.TrustKind_TRUST_KIND_MANIFEST && !r.GetInstalledMatches() {
			t.Fatalf("installed %v does not match its record", k)
		}
	}
	if !bytes.Equal(b.GetKeysetSignedBytes(), fx.keyset) {
		t.Fatal("keyset_signed_bytes is not the keyset file")
	}
	if cas := b.GetControlplaneCaSha256(); len(cas) != 1 || !bytes.Equal(cas[0], sha(fx.caDER)) {
		t.Fatalf("controlplane_ca_sha256 %x", cas)
	}
	if b.GetRecoveryPending() || len(b.GetRecoveryId()) != 0 || b.RecoveryFloor != nil || len(b.GetFrozen()) != 0 {
		t.Fatal("recovery or frozen fields on a fresh install")
	}
}

// R31: without the result key every reply carries unsigned_body only, and
// unsigned bodies carry no result_sequence.
func TestStatusWithoutResultKey(t *testing.T) {
	fx := newTrustFix(t)
	st := *fx.st
	st.Key = nil
	st.Health = append([]wardenv1.HealthCondition(nil), hcNoSeed)
	s := fx.serviceWith(&st)
	b, r := fx.statusOn(s, &st, ipcserver.PeerAgent, nil)
	if r.GetSigned() != nil || len(r.GetUnsignedBody()) == 0 {
		t.Fatal("want unsigned_body set and signed absent")
	}
	if b.GetResultSequence() != 0 || len(b.GetResultPublicKey()) != 0 {
		t.Fatalf("unsigned body result_sequence %d result_public_key %x", b.GetResultSequence(), b.GetResultPublicKey())
	}
	if !hasCond(b.GetConditions(), hcNoSeed) || b.GetHealthy() {
		t.Fatalf("conditions %v healthy %v", b.GetConditions(), b.GetHealthy())
	}
}

// executor-ipc §4.9: a controlplane-ca.pem that cannot be read or parsed is
// reported, and no hash is sent.
func TestStatusControlPlaneCAUnreadable(t *testing.T) {
	for name, setup := range map[string]func(fx *trustFix){
		"not PEM": func(fx *trustFix) {
			writeMode(fx.t, fx.paths.ControlPlaneCA, []byte("FAKE-NOT-A-CERTIFICATE\n"), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newTrustFix(t)
			setup(fx)
			b := fx.status(fx.service())
			if !hasCond(b.GetConditions(), hcCAUnreadable) || len(b.GetControlplaneCaSha256()) != 0 {
				t.Fatalf("conditions %v controlplane_ca_sha256 %x", b.GetConditions(), b.GetControlplaneCaSha256())
			}
		})
	}
}
