package executor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"regexp"
	"slices"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/envelope"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
	"github.com/nofal82/warden-agent/internal/executorstore"
	"github.com/nofal82/warden-agent/internal/trustdoc"
)

// File limits: the trust-document kinds of signing-and-updates §4.2, a
// canonical Ed25519 PEM (§4.3) and the CA file of executor-ipc R12.
const (
	maxRootKeyBytes = 4096
	maxCAFileBytes  = 16384
	serverIDLen     = 36
)

var uuidV4RE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// trust is one immutable view of the trust state, published after every
// change under the R20 mutex and read by STATUS without waiting (R21).
type trust struct {
	state     wardenv1.TrustState
	file      *wardenv1.TrustStateFile // nil unless state is AVAILABLE
	rootFP    []byte
	keyset    *trustdoc.Keyset
	keysetRaw []byte
	envKeys   *envelope.KeySet // the keyset's envelope-role keys; nil trusts nothing
	catalog   *trustdoc.VerifiedCatalog
	manifest  *trustdoc.Manifest
	caHashes  [][]byte
	caOK      bool
}

// loadAnyCatalog stands in for the catalog when an installed manifest is
// re-read: the "exists in the catalog" check runs at install time only, so
// a restart never rejects the installed manifest (action-envelope R33).
type loadAnyCatalog struct{}

func (loadAnyCatalog) MaxActStepsPerHour(string) (uint32, bool) { return 60, true }

// load reads every trust file from scratch (R34a: after taking the lock,
// at start and on SIGHUP). The server identity is read once, by NewService.
func (s *Service) load() *trust {
	t := &trust{state: s.lockState()}
	root, rootFP, rootErr := readRootKey(s.p, s.paths.RootKey)
	t.rootFP = rootFP
	t.caHashes, t.caOK = readCAHashes(s.p, s.paths.ControlPlaneCA)
	if t.state != wardenv1.TrustState_TRUST_STATE_AVAILABLE {
		return t
	}
	s.openStore()
	raw, err := s.p.ReadFile(s.paths.TrustState, 0o600, 1, MaxTrustStateBytes)
	if err == nil {
		t.file, err = ParseTrustState(raw)
	}
	if err != nil {
		// R31 budget: the failure class and the hash of what was read.
		sum := sha256.Sum256(raw)
		slog.Error("trust state needs repair by root", "err", err, "sha256", sum[:], "read", len(raw))
		t.state, t.file = wardenv1.TrustState_TRUST_STATE_NEEDS_REPAIR, nil
		return t
	}
	if rootErr != nil {
		slog.Error("root key unusable; no document is installed", "err", rootErr)
		return t
	}
	if b, err := s.p.ReadFile(s.paths.Keyset, 0o600, 1, trustdoc.MaxKeysetBytes); err == nil {
		if ks, err := trustdoc.VerifyKeyset(b, root); err == nil && hashIs(ks.Hash(), t.file.GetKeyset()) {
			t.keyset, t.keysetRaw = ks, b
			t.envKeys = envelopeKeys(ks)
		}
	}
	if t.keyset != nil {
		if b, err := s.p.ReadFile(s.paths.Catalog, 0o600, 1, trustdoc.MaxCatalogBytes); err == nil {
			if c, err := trustdoc.VerifyCatalog(b, t.keyset); err == nil && hashIs(c.Hash, t.file.GetCatalog()) {
				t.catalog = c
			}
		}
	}
	if t.keyset == nil || t.catalog == nil {
		slog.Error("installed keyset or catalog does not match its record; not installed")
	}
	if t.catalog != nil && s.serverID != "" && t.file.GetManifest().GetHashState() == wardenv1.HashState_HASH_STATE_KNOWN {
		if b, err := s.p.ReadFile(s.paths.Manifest, 0o600, 1, trustdoc.MaxManifestBytes); err == nil {
			cfg := trustdoc.ManifestConfig{Keyset: t.keyset, Catalog: loadAnyCatalog{}, ServerID: s.serverID, Now: s.now}
			if m, err := trustdoc.VerifyManifest(b, cfg); err == nil && hashIs(m.Hash, t.file.GetManifest()) {
				t.manifest = m
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("installed manifest unreadable", "err", err)
		}
	}
	return t
}

// envelopeKeys is the keyset's envelope-role keys for the verifier. The
// keyset already passed VerifyKeyset, so a refusal here trusts nothing.
func envelopeKeys(ks *trustdoc.Keyset) *envelope.KeySet {
	var keys []envelope.TrustedKey
	for _, k := range ks.EnvelopeKeys() {
		keys = append(keys, envelope.TrustedKey{PublicKey: k.PublicKey, NotBefore: k.NotBefore, NotAfter: k.NotAfter})
	}
	set, err := envelope.NewKeySet(keys...)
	if err != nil {
		slog.Error("envelope keys refused; no envelope is trusted", "err", err)
		return nil
	}
	return set
}

// openStore opens the store once the R34a lock is held, and again after a
// failure (a reload retries); the start prune follows once the trust state
// is loaded (Reload).
func (s *Service) openStore() {
	if s.db != nil {
		return
	}
	db, err := store.Open(s.p, s.paths.Store)
	if err != nil {
		slog.Error("executor store unavailable; every envelope is rejected", "err", err)
		return
	}
	s.db, s.pruned = db, 0
}

// lockState takes the R34a lock if it is not held yet.
func (s *Service) lockState() wardenv1.TrustState {
	if s.lock != nil {
		return wardenv1.TrustState_TRUST_STATE_AVAILABLE
	}
	f, err := s.p.Lock(s.paths.TrustLock)
	switch {
	case err == nil:
		s.lock = f
		return wardenv1.TrustState_TRUST_STATE_AVAILABLE
	case errors.Is(err, rootfile.ErrLockHeld):
		return wardenv1.TrustState_TRUST_STATE_RECOVERY_IN_PROGRESS
	case errors.Is(err, fs.ErrNotExist):
		return wardenv1.TrustState_TRUST_STATE_LOCK_FILE_MISSING
	}
	slog.Error("trust-state lock refused", "err", err)
	return wardenv1.TrustState_TRUST_STATE_NEEDS_REPAIR
}

// hashIs is the installed-must-match-recorded rule of R34a, over the hash
// of the same bytes that were verified and are used.
func hashIs(h [sha256.Size]byte, r *wardenv1.TrustRecord) bool {
	return r.GetHashState() == wardenv1.HashState_HASH_STATE_KNOWN && bytes.Equal(h[:], r.GetHash())
}

// readRootKey accepts only the canonical PEM of signing-and-updates §4.3:
// one PUBLIC KEY block, no headers, nothing before or after but one final
// newline, an Ed25519 DER that re-marshals to the same bytes.
// It also returns the fingerprint, the SHA-256 of that DER (§4.7 field 19).
func readRootKey(p rootfile.Policy, path string) (ed25519.PublicKey, []byte, error) {
	b, err := p.ReadFile(path, 0o600, 1, maxRootKeyBytes)
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" || !bytes.Equal(pem.EncodeToMemory(blk), b) {
		return nil, nil, errors.New("root key is not one canonical PUBLIC KEY block")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	key, ok := pub.(ed25519.PublicKey)
	if der, merr := x509.MarshalPKIXPublicKey(key); err != nil || !ok || merr != nil || !bytes.Equal(der, blk.Bytes) {
		return nil, nil, errors.New("root key is not a canonical Ed25519 public key")
	}
	fp := sha256.Sum256(blk.Bytes)
	return key, fp[:], nil
}

// readCAHashes caches the SHA-256 of each certificate DER in
// controlplane-ca.pem (R21; 1 or 2 certificates, signing-and-updates §4.11).
func readCAHashes(p rootfile.Policy, path string) ([][]byte, bool) {
	b, err := p.ReadPublicFile(path, 0o644, 1, maxCAFileBytes)
	if err != nil {
		return nil, false
	}
	var out [][]byte
	for len(b) > 0 && len(out) <= 2 {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil || blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 {
			return nil, false
		}
		if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
			return nil, false
		}
		sum := sha256.Sum256(blk.Bytes)
		out = append(out, sum[:])
	}
	if len(out) < 1 || len(out) > 2 || len(b) != 0 {
		return nil, false
	}
	slices.SortFunc(out, bytes.Compare)
	return out, true
}

// readServerID is agent-identity R4: read once at start, the 36 bytes of a
// lowercase UUID v4. Mode 0400 (agent-identity §4.7) and 0600
// (agent-packaging §4.3) both meet R4, so both are accepted.
func readServerID(p rootfile.Policy, path string) string {
	b, err := p.ReadFile(path, 0o400, serverIDLen, serverIDLen)
	if err != nil {
		b, err = p.ReadFile(path, 0o600, serverIDLen, serverIDLen)
	}
	if err != nil || !uuidV4RE.Match(b) {
		slog.Error("server identity missing, re-run the installer", "err", err)
		return ""
	}
	return string(b)
}

// installed is the §4.6.2 field 9 table: exactly 3 records, by kind.
func (t *trust) installed() []*wardenv1.InstalledDocument {
	if t.file == nil {
		return nil
	}
	recs := []*wardenv1.TrustRecord{t.file.GetKeyset(), t.file.GetCatalog(), t.file.GetManifest()}
	match := []bool{t.keyset != nil, t.catalog != nil, t.manifest != nil}
	out := make([]*wardenv1.InstalledDocument, len(recs))
	for i, r := range recs { // TrustKind KEYSET = 1, CATALOG = 2, MANIFEST = 3
		out[i] = &wardenv1.InstalledDocument{Kind: wardenv1.TrustKind(i + 1), SequenceState: r.GetSequenceState(), // #nosec G115 -- i < 3
			Sequence: r.GetSequence(), HashState: r.GetHashState(), Hash: r.GetHash(), InstalledMatches: match[i]}
	}
	return out
}
