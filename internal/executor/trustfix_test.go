//go:build wardentest

package executor

// Shared fixture for the trust-state, INSTALL_MANIFEST and STATUS tests
// (issue #76; action-envelope §4.4a, R34a, R37, R43, §4.6 D5–D7;
// executor-ipc R19–R25, R34–R36a, §4.6.2, §4.7, §4.9). Nothing here is a
// real secret: every Ed25519 and P-256 key is generated at runtime and
// fixed hash-shaped bytes are built with bytes.Repeat.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io/fs"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/executor/primitives"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
	"github.com/nofal82/warden-agent/internal/trustdoc"
	"github.com/nofal82/warden-agent/internal/truststate"
)

// The Service is the IPC handler (api76: "Service is the Handler").
var _ ipcserver.Handler = (*Service)(nil)

// fakeNow is the fixed executor clock (2027-01-15), in Unix seconds.
const fakeNow int64 = 1_800_000_000

const (
	serverA = "6f1c2d3e-4a5b-4c6d-8e7f-90a1b2c3d4e5"
	serverB = "7a8b9c0d-1e2f-4a3b-9c4d-5e6f7a8b9c0d"

	validFrom  = fakeNow - 1000
	validUntil = fakeNow + 1000

	maxSequenceStep = 1 << 20 // MAX_SEQUENCE_STEP (action-envelope R32–R34)
)

// Domain literals are written out independently of the package constants
// so a wrong constant cannot make the tests agree with a wrong
// implementation.
const (
	litKeyset      = "warden/v1/envelope-keyset\x00"
	litCatalog     = "warden/v1/playbook-catalog\x00"
	litManifest    = "warden/v1/server-manifest\x00"
	litStatus      = "warden/v1/executor-status\x00"
	litTrustResult = "warden/v1/executor-trust-result\x00"
)

// Short names for the enums the tests compare.
const (
	seqRecorded = wardenv1.SequenceState_SEQUENCE_STATE_RECORDED
	seqNone     = wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED
	hashKnown   = wardenv1.HashState_HASH_STATE_KNOWN
	hashUnknown = wardenv1.HashState_HASH_STATE_UNKNOWN

	recNone    = wardenv1.RecoveryState_RECOVERY_STATE_NO_RECOVERY
	recPending = wardenv1.RecoveryState_RECOVERY_STATE_PENDING
	recCleared = wardenv1.RecoveryState_RECOVERY_STATE_CLEARED
	floorNone  = wardenv1.FloorState_FLOOR_STATE_NO_FLOOR
	floorRec   = wardenv1.FloorState_FLOOR_STATE_FLOOR_RECORDED

	tsAvailable = wardenv1.TrustState_TRUST_STATE_AVAILABLE
	tsRecovery  = wardenv1.TrustState_TRUST_STATE_RECOVERY_IN_PROGRESS
	tsLockGone  = wardenv1.TrustState_TRUST_STATE_LOCK_FILE_MISSING
	tsRepair    = wardenv1.TrustState_TRUST_STATE_NEEDS_REPAIR

	resInstalled = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_INSTALLED
	resNoChange  = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_NO_CHANGE
	resInvalid   = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_MANIFEST_INVALID
	resRollback  = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_MANIFEST_ROLLBACK
	resConflict  = wardenv1.TrustInstallResult_TRUST_INSTALL_RESULT_SEQUENCE_CONFLICT

	hcRecovery     = wardenv1.HealthCondition_HEALTH_CONDITION_RECOVERY_IN_PROGRESS
	hcLockMissing  = wardenv1.HealthCondition_HEALTH_CONDITION_LOCK_FILE_MISSING
	hcNeedsRepair  = wardenv1.HealthCondition_HEALTH_CONDITION_TRUST_STATE_NEEDS_REPAIR
	hcNoServerID   = wardenv1.HealthCondition_HEALTH_CONDITION_SERVER_IDENTITY_MISSING
	hcHashMismatch = wardenv1.HealthCondition_HEALTH_CONDITION_DOCUMENT_HASH_MISMATCH
	hcStore        = wardenv1.HealthCondition_HEALTH_CONDITION_STORE_UNAVAILABLE
	hcNoSeed       = wardenv1.HealthCondition_HEALTH_CONDITION_RESULT_KEY_MISSING_OR_INVALID
	hcCAUnreadable = wardenv1.HealthCondition_HEALTH_CONDITION_CONTROLPLANE_CA_FILE_UNREADABLE
	hcDBFile       = wardenv1.HealthCondition_HEALTH_CONDITION_DB_CONDITIONS_FILE_UNREADABLE
)

func ownPID() int32 {
	p := os.Getpid()
	if p < 0 || p > math.MaxInt32 {
		panic("pid out of range")
	}
	return int32(p)
}

func h32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func sha(b ...[]byte) []byte {
	h := sha256.New()
	for _, p := range b {
		h.Write(p)
	}
	return h.Sum(nil)
}

func detMarshal(tb testing.TB, m proto.Message) []byte {
	tb.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		tb.Fatalf("marshal: %v", err)
	}
	return b
}

type edKey struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newEd(tb testing.TB) edKey {
	tb.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("ed25519 key: %v", err)
	}
	return edKey{pub: pub, priv: priv}
}

func spkiDER(tb testing.TB, pub any) []byte {
	tb.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		tb.Fatalf("marshal SPKI: %v", err)
	}
	return der
}

// --- trust records ---

func known(seq uint64, h []byte) *wardenv1.TrustRecord {
	return &wardenv1.TrustRecord{SequenceState: seqRecorded, Sequence: seq, HashState: hashKnown, Hash: h}
}

func noneAccepted() *wardenv1.TrustRecord {
	return &wardenv1.TrustRecord{SequenceState: seqNone, HashState: hashUnknown}
}

func repaired(seq uint64) *wardenv1.TrustRecord {
	return &wardenv1.TrustRecord{SequenceState: seqRecorded, Sequence: seq, HashState: hashUnknown}
}

// --- the fixture ---

type trustFix struct {
	t       *testing.T
	top     string
	p       rootfile.Policy
	paths   Paths
	st      *State
	root    edKey
	env     edKey
	man     edKey
	rel     *ecdsa.PrivateKey
	caDER   []byte
	keyset  []byte // keyset file bytes (a SignedDocument)
	catalog []byte
	ks      *trustdoc.Keyset
	cat     *trustdoc.VerifiedCatalog
	clock   func() time.Time
	prims   primitives.Set // the registry given to NewService (#77)
}

func mkdirMode(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := chmodDir(path, mode); err != nil {
		t.Fatal(err)
	}
}

// newTrustFix builds a complete freshly installed server under a temporary
// top: result key, executor.conf, server-id, root key, keyset, catalog, the
// installer's trust-state file, the lock file and controlplane-ca.pem. The
// manifest is absent ("none accepted").
func newTrustFix(t *testing.T) *trustFix {
	t.Helper()
	hardened(t)
	top := t.TempDir()
	if err := chmodDir(top, 0o700); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Join(top, "etc")
	mkdirMode(t, etc, 0o700)
	mkdirMode(t, filepath.Join(etc, "envelope-keys"), 0o700)
	mkdirMode(t, filepath.Join(top, "var"), 0o755)
	mkdirMode(t, filepath.Join(top, "var", "lib"), 0o755)
	lib := filepath.Join(top, "var", "lib", "warden-executor")
	mkdirMode(t, lib, 0o700)
	agentEtc := filepath.Join(top, "etc-agent")
	mkdirMode(t, agentEtc, 0o755) // controlplane-ca.pem's directory need not be 0700

	fx := &trustFix{
		t: t, top: top,
		p: rootfile.ForTest(ownUID(), top),
		paths: Paths{
			Conf:           filepath.Join(etc, "executor.conf"),
			Seed:           filepath.Join(etc, "result-key.seed"),
			SocketDir:      filepath.Join(top, "run"),
			ServerID:       filepath.Join(etc, "server-id"),
			RootKey:        filepath.Join(etc, "root-key.pub"),
			Keyset:         filepath.Join(etc, "envelope-keys", "keyset"),
			Catalog:        filepath.Join(etc, "catalog"),
			Manifest:       filepath.Join(etc, "manifest"),
			TrustState:     filepath.Join(lib, "trust-state"),
			TrustLock:      filepath.Join(lib, "trust-state.lock"),
			ControlPlaneCA: filepath.Join(agentEtc, "controlplane-ca.pem"),
			Store:          filepath.Join(lib, "envelopes"),
		},
		root:  newEd(t),
		env:   newEd(t),
		man:   newEd(t),
		clock: func() time.Time { return time.Unix(fakeNow, 0) },
	}
	rel, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fx.rel = rel
	fx.caDER = selfSignedCA(t)

	writeGoodFiles(t, fx.paths)
	st, err := Start(fx.p, fx.paths, bootReader())
	if err != nil || st.Key == nil || st.Conf == nil {
		t.Fatalf("Start: %v (key %v conf %v)", err, st != nil && st.Key != nil, st != nil && st.Conf != nil)
	}
	fx.st = st

	fx.keyset = fx.sealKeyset(fx.keysetBody(1))
	fx.ks, err = trustdoc.VerifyKeyset(fx.keyset, fx.root.pub)
	if err != nil {
		t.Fatalf("fixture keyset refused: %v", err)
	}
	fx.catalog = fx.sealCatalog(catalogBody())
	fx.cat, err = trustdoc.VerifyCatalog(fx.catalog, fx.ks)
	if err != nil {
		t.Fatalf("fixture catalog refused: %v", err)
	}

	writeMode(t, fx.paths.ServerID, []byte(serverA), 0o600)
	writeMode(t, fx.paths.RootKey, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiDER(t, fx.root.pub)}), 0o600)
	writeMode(t, fx.paths.Keyset, fx.keyset, 0o600)
	writeMode(t, fx.paths.Catalog, fx.catalog, 0o600)
	fx.writeTrust(fx.installerState())
	writeMode(t, fx.paths.TrustLock, nil, 0o600)
	writeMode(t, fx.paths.ControlPlaneCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fx.caDER}), 0o644)
	return fx
}

func selfSignedCA(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "warden-test-ca"},
		NotBefore:             time.Unix(validFrom, 0),
		NotAfter:              time.Unix(validUntil, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// --- documents ---

func (fx *trustFix) keysetBody(seq uint64) *wardenv1.KeysetBody {
	b := &wardenv1.KeysetBody{
		FormatVersion: 1,
		Sequence:      seq,
		SignedAt:      fakeNow - 10,
		Keys: []*wardenv1.KeyEntry{
			{Role: wardenv1.KeyRole_KEY_ROLE_ENVELOPE, PublicKey: fx.env.pub, NotBefore: validFrom, NotAfter: validUntil},
			{Role: wardenv1.KeyRole_KEY_ROLE_MANIFEST, PublicKey: fx.man.pub, NotBefore: validFrom, NotAfter: validUntil},
		},
		ControlplaneCas: []*wardenv1.CaEntry{{Fingerprint: sha(fx.caDER), NotBefore: validFrom, NotAfter: validUntil}},
		ReleaseKeys:     [][]byte{spkiDER(fx.t, &fx.rel.PublicKey)},
	}
	sort.SliceStable(b.Keys, func(i, j int) bool { return bytes.Compare(b.Keys[i].PublicKey, b.Keys[j].PublicKey) < 0 })
	return b
}

func (fx *trustFix) sealKeyset(b *wardenv1.KeysetBody) []byte {
	body := detMarshal(fx.t, b)
	return detMarshal(fx.t, &wardenv1.SignedDocument{
		KeyId:     sha(spkiDER(fx.t, fx.root.pub)),
		Body:      body,
		Signature: ed25519.Sign(fx.root.priv, append([]byte(litKeyset), body...)),
	})
}

func catStep(id string, rk wardenv1.RollbackKind, ps ...wardenv1.Primitive) *wardenv1.CatalogStep {
	return &wardenv1.CatalogStep{StepId: id, AllowedPrimitives: ps, RollbackKind: rk}
}

// catalogBody has two playbooks: disk-cleanup (10 act steps per hour) and
// service-recover (default 3).
func catalogBody() *wardenv1.CatalogBody {
	na := wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE
	return &wardenv1.CatalogBody{
		FormatVersion: 1,
		Sequence:      1,
		PublishedAt:   fakeNow - 10,
		Entries: []*wardenv1.CatalogEntry{
			{
				PlaybookId: "disk-cleanup", Version: "1.4.0", Digest: h32(0x61),
				Steps:   []*wardenv1.CatalogStep{catStep("check", na, 1, 2), catStep("clean", wardenv1.RollbackKind_ROLLBACK_KIND_HOUSEKEEPING, 17)},
				MaxRisk: wardenv1.Risk_RISK_MEDIUM, AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2,
				MaxActStepsPerHour: proto.Uint32(10),
			},
			{
				PlaybookId: "service-recover", Version: "2.0.1", Digest: h32(0x62),
				Steps:   []*wardenv1.CatalogStep{catStep("restart", wardenv1.RollbackKind_ROLLBACK_KIND_NONE_NEEDED, 11, 12), catStep("status", na, 3)},
				MaxRisk: wardenv1.Risk_RISK_LOW, AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2,
				UnitCategories: []wardenv1.UnitCategory{wardenv1.UnitCategory_UNIT_CATEGORY_WEB},
			},
		},
	}
}

func (fx *trustFix) sealCatalog(b *wardenv1.CatalogBody) []byte {
	body := detMarshal(fx.t, b)
	digest := sha256.Sum256(append([]byte(litCatalog), body...))
	sig, err := ecdsa.SignASN1(rand.Reader, fx.rel, digest[:])
	if err != nil {
		fx.t.Fatal(err)
	}
	return detMarshal(fx.t, &wardenv1.SignedDocument{KeyId: sha(spkiDER(fx.t, &fx.rel.PublicKey)), Body: body, Signature: sig})
}

func manifestBody(seq uint64, issuedAt int64) *wardenv1.ManifestBody {
	return &wardenv1.ManifestBody{
		FormatVersion: 1,
		ServerId:      serverA,
		Sequence:      seq,
		IssuedAt:      issuedAt,
		Playbooks: []*wardenv1.EnabledPlaybook{
			{PlaybookId: "disk-cleanup", AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2, MaxActStepsPerHour: proto.Uint32(5)},
			{PlaybookId: "service-recover", AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L1},
		},
	}
}

func sealManifestWith(tb testing.TB, k edKey, b *wardenv1.ManifestBody) []byte {
	tb.Helper()
	body := detMarshal(tb, b)
	return detMarshal(tb, &wardenv1.SignedDocument{
		KeyId:     sha(k.pub), // manifest key id: SHA-256 of the raw key
		Body:      body,
		Signature: ed25519.Sign(k.priv, append([]byte(litManifest), body...)),
	})
}

// manifest returns a manifest signed by the manifest-role key; mut may
// change the body first.
func (fx *trustFix) manifest(seq uint64, issuedAt int64, mut func(*wardenv1.ManifestBody)) []byte {
	b := manifestBody(seq, issuedAt)
	if mut != nil {
		mut(b)
	}
	return sealManifestWith(fx.t, fx.man, b)
}

// manifestHash is the R7 hash the executor records for raw.
func (fx *trustFix) manifestHash(raw []byte) []byte {
	m, err := trustdoc.VerifyManifest(raw, trustdoc.ManifestConfig{Keyset: fx.ks, Catalog: fx.cat, ServerID: serverA, Now: fx.clock})
	if err != nil {
		fx.t.Fatalf("fixture manifest refused: %v", err)
	}
	return m.Hash[:]
}

// --- trust-state file ---

func (fx *trustFix) installerState() *wardenv1.TrustStateFile {
	ksHash, catHash := fx.ks.Hash(), fx.cat.Hash
	return &wardenv1.TrustStateFile{
		FormatVersion: 1,
		Keyset:        known(1, ksHash[:]),
		Catalog:       known(1, catHash[:]),
		Manifest:      noneAccepted(),
		RecoveryState: recNone,
		FloorState:    floorNone,
	}
}

func (fx *trustFix) writeTrust(ts *wardenv1.TrustStateFile) {
	writeMode(fx.t, fx.paths.TrustState, detMarshal(fx.t, ts), 0o600)
}

// readTrust re-parses the trust-state file as the executor wrote it.
func (fx *trustFix) readTrust() *wardenv1.TrustStateFile {
	fx.t.Helper()
	b, err := os.ReadFile(fx.paths.TrustState)
	if err != nil {
		fx.t.Fatal(err)
	}
	ts, err := truststate.ParseTrustState(b)
	if err != nil {
		fx.t.Fatalf("executor wrote a trust-state file it would refuse: %v", err)
	}
	return ts
}

// --- service calls ---

func (fx *trustFix) service() *Service {
	return fx.serviceWith(fx.st)
}

func (fx *trustFix) serviceWith(st *State) *Service {
	fx.t.Helper()
	s := NewService(fx.p, fx.paths, st, fx.clock, fx.prims)
	if s == nil {
		fx.t.Fatal("NewService returned nil")
	}
	fx.t.Cleanup(s.Close)
	return s
}

func (fx *trustFix) request(peer ipcserver.Peer, ty ipcserver.Type, payload []byte) ipcserver.Request {
	return ipcserver.Request{Peer: peer, Type: ty, Payload: payload, UID: ownUID(), PID: ownPID()}
}

// signedBody checks the reply has exactly one of signed and unsigned_body,
// verifies a signature under domain with the state's result key, and
// returns the body bytes.
func (fx *trustFix) signedBody(st *State, signed *wardenv1.SignedDocument, unsigned []byte, domain string) []byte {
	fx.t.Helper()
	if (signed == nil) == (len(unsigned) == 0) {
		fx.t.Fatalf("reply must carry exactly one of signed (%v) and unsigned_body (%d bytes)", signed != nil, len(unsigned))
	}
	if st.Key == nil {
		if signed != nil {
			fx.t.Fatal("signed reply without a result key")
		}
		return unsigned
	}
	if signed == nil {
		fx.t.Fatal("unsigned reply although the result key is available")
	}
	id := st.Key.KeyID()
	if !bytes.Equal(signed.GetKeyId(), id[:]) {
		fx.t.Fatal("reply key_id is not the result key id")
	}
	if !ed25519.Verify(st.Key.Public(), append([]byte(domain), signed.GetBody()...), signed.GetSignature()) {
		fx.t.Fatalf("reply signature does not verify under %q", domain)
	}
	return signed.GetBody()
}

func (fx *trustFix) statusOn(s *Service, st *State, peer ipcserver.Peer, challenge []byte) (*wardenv1.ExecutorStatusBody, *wardenv1.StatusReply) {
	fx.t.Helper()
	out, err := s.Dispatch(context.Background(), fx.request(peer, ipcserver.TypeStatus, challenge))
	if err != nil {
		fx.t.Fatalf("STATUS: %v", err)
	}
	var r wardenv1.StatusReply
	if err := proto.Unmarshal(out, &r); err != nil {
		fx.t.Fatalf("StatusReply: %v", err)
	}
	var body wardenv1.ExecutorStatusBody
	if err := proto.Unmarshal(fx.signedBody(st, r.GetSigned(), r.GetUnsignedBody(), litStatus), &body); err != nil {
		fx.t.Fatalf("ExecutorStatusBody: %v", err)
	}
	return &body, &r
}

func (fx *trustFix) status(s *Service) *wardenv1.ExecutorStatusBody {
	fx.t.Helper()
	b, _ := fx.statusOn(s, fx.st, ipcserver.PeerAgent, nil)
	return b
}

func (fx *trustFix) decodeTrust(st *State, out []byte) *wardenv1.TrustInstallResultBody {
	fx.t.Helper()
	var r wardenv1.TrustInstallReply
	if err := proto.Unmarshal(out, &r); err != nil {
		fx.t.Fatalf("TrustInstallReply: %v", err)
	}
	var body wardenv1.TrustInstallResultBody
	if err := proto.Unmarshal(fx.signedBody(st, r.GetSigned(), r.GetUnsignedBody(), litTrustResult), &body); err != nil {
		fx.t.Fatalf("TrustInstallResultBody: %v", err)
	}
	if body.GetKind() != wardenv1.TrustKind_TRUST_KIND_MANIFEST || body.GetFormatVersion() != 1 {
		fx.t.Fatalf("kind %v format_version %d", body.GetKind(), body.GetFormatVersion())
	}
	if !bytes.Equal(body.GetBootId(), fx.st.BootID[:]) {
		fx.t.Fatal("trust result boot_id is not State.BootID")
	}
	return &body
}

func (fx *trustFix) installOn(s *Service, peer ipcserver.Peer, raw []byte) *wardenv1.TrustInstallResultBody {
	fx.t.Helper()
	out, err := s.Dispatch(context.Background(), fx.request(peer, ipcserver.TypeInstallManifest, raw))
	if err != nil {
		fx.t.Fatalf("INSTALL_MANIFEST: %v", err)
	}
	b := fx.decodeTrust(fx.st, out)
	if !bytes.Equal(b.GetDocumentSha256(), sha(raw)) {
		fx.t.Fatal("document_sha256 is not SHA-256 of the payload")
	}
	if b.ReceivedLength == nil || int(b.GetReceivedLength()) != len(raw) {
		fx.t.Fatalf("received_length %v, want %d", b.ReceivedLength, len(raw))
	}
	return b
}

func (fx *trustFix) install(s *Service, raw []byte) *wardenv1.TrustInstallResultBody {
	fx.t.Helper()
	return fx.installOn(s, ipcserver.PeerAgent, raw)
}

func (fx *trustFix) mustInstall(s *Service, raw []byte) {
	fx.t.Helper()
	if r := fx.install(s, raw).GetResult(); r != resInstalled {
		fx.t.Fatalf("base manifest: %v, want INSTALLED", r)
	}
}

// --- file snapshots: a refusal writes nothing ---

type fileSnap struct {
	data string
	mod  time.Time
	mode fs.FileMode
	link string
}

// snapshot records every entry under the trust-state and /etc directories,
// so a refusal that writes, renames, creates a temp file or touches an
// mtime is seen.
func (fx *trustFix) snapshot() map[string]fileSnap {
	fx.t.Helper()
	out := map[string]fileSnap{}
	for _, dir := range []string{filepath.Dir(fx.paths.TrustState), filepath.Dir(fx.paths.ServerID), filepath.Dir(fx.paths.Keyset)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			fx.t.Fatal(err)
		}
		for _, e := range entries {
			p := filepath.Join(dir, e.Name())
			fi, err := os.Lstat(p)
			if err != nil {
				fx.t.Fatal(err)
			}
			s := fileSnap{mod: fi.ModTime(), mode: fi.Mode()}
			switch {
			case fi.Mode()&fs.ModeSymlink != 0:
				s.link, _ = os.Readlink(p)
			case fi.Mode().IsRegular():
				b, err := os.ReadFile(filepath.Clean(p)) // p comes from the fixture's own temp-tree walk
				if err != nil {
					fx.t.Fatal(err)
				}
				s.data = string(b)
			}
			out[p] = s
		}
	}
	return out
}

func (fx *trustFix) wantUnchanged(before map[string]fileSnap) {
	fx.t.Helper()
	after := fx.snapshot()
	for p, b := range before {
		a, ok := after[p]
		if !ok {
			fx.t.Fatalf("%s removed by a refused request", p)
		}
		if a != b {
			fx.t.Fatalf("%s changed by a refused request", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			fx.t.Fatalf("%s created by a refused request", p)
		}
	}
}

// --- assertions ---

func hasCond(cs []wardenv1.HealthCondition, c wardenv1.HealthCondition) bool {
	return slices.Contains(cs, c)
}

func wantSortedDistinct(t *testing.T, cs []wardenv1.HealthCondition) {
	t.Helper()
	for i := 1; i < len(cs); i++ {
		if cs[i-1] >= cs[i] {
			t.Fatalf("conditions %v not strictly ascending", cs)
		}
	}
}

// wantInstalledTable checks the three-row installed table sorted by kind.
func wantInstalledTable(t *testing.T, rows []*wardenv1.InstalledDocument) {
	t.Helper()
	want := []wardenv1.TrustKind{wardenv1.TrustKind_TRUST_KIND_KEYSET, wardenv1.TrustKind_TRUST_KIND_CATALOG, wardenv1.TrustKind_TRUST_KIND_MANIFEST}
	if len(rows) != 3 {
		t.Fatalf("installed has %d rows, want 3", len(rows))
	}
	for i, r := range rows {
		if r.GetKind() != want[i] {
			t.Fatalf("installed[%d] kind %v, want %v (sorted by kind)", i, r.GetKind(), want[i])
		}
	}
}

func row(rows []*wardenv1.InstalledDocument, k wardenv1.TrustKind) *wardenv1.InstalledDocument {
	for _, r := range rows {
		if r.GetKind() == k {
			return r
		}
	}
	return nil
}
