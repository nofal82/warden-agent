package trustdoc

import (
	"crypto/elliptic"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// TestKeysetSizeBound (§4.2): the largest valid keyset, every list at its
// limit and two audit checkpoint entries, verifies and stays under 1 KiB,
// far below MAX_KEYSET_BYTES.
func TestKeysetSizeBound(t *testing.T) {
	fx := newFixture(t)
	env2, man2 := newKey(t), newKey(t)
	raw := fx.keysetDoc(t, func(b *wardenv1.KeysetBody) {
		b.Sequence = 1<<63 - 1
		b.SignedAt = maxTime
		b.Keys = append(b.Keys,
			&wardenv1.KeyEntry{Role: wardenv1.KeyRole_KEY_ROLE_ENVELOPE, PublicKey: env2.pub, NotBefore: validFrom, NotAfter: validUntil},
			&wardenv1.KeyEntry{Role: wardenv1.KeyRole_KEY_ROLE_MANIFEST, PublicKey: man2.pub, NotBefore: validFrom, NotAfter: validUntil})
		b.ControlplaneCas = append(b.ControlplaneCas, &wardenv1.CaEntry{Fingerprint: randBytes(t, 32), NotBefore: validFrom, NotAfter: validUntil})
		b.ReleaseKeys = append(b.ReleaseKeys, ecdsaDER(t, elliptic.P256()))
		b.AuditCheckpointKeys = []*wardenv1.CheckpointKeyEntry{cpEntry(randBytes(t, 32)), cpEntry(randBytes(t, 32))}
		sortKeyset(b)
	})
	if _, err := VerifyKeyset(raw, fx.root.pub); err != nil {
		t.Fatalf("largest valid keyset refused: %v", err)
	}
	if len(raw) >= 1024 {
		t.Errorf("largest keyset is %d bytes, want under 1 KiB (§4.2)", len(raw))
	}
}

// TestManifestSizeBound (§4.2): the largest valid manifest, every list at
// its limit with names of the greatest length, verifies and stays under
// 20 KiB, below MAX_MANIFEST_BYTES.
func TestManifestSizeBound(t *testing.T) {
	fx := newFixture(t)
	ks := fx.keyset(t, nil)
	cat := fakeCatalog{}
	// Ids of 63 characters, sorted because the suffix is zero-padded.
	id := func(prefix string, i int) string {
		s := fmt.Sprintf("%s%02d", prefix, i)
		return s + strings.Repeat("a", 63-len(s))
	}
	// Unit names of 249 characters, the longest the pattern allows.
	unit := func(prefix string, i int) string {
		s := fmt.Sprintf("%s%02d", prefix, i)
		return s + strings.Repeat("x", 249-len(".service")-len(s)) + ".service"
	}
	raw := fx.manifestDoc(t, func(b *wardenv1.ManifestBody) {
		b.Sequence = 1<<63 - 1
		b.PostRecovery = randBytes(t, postRecoveryLen)
		b.Playbooks, b.Unfreeze, b.BackupUnits, b.AdminListedUnits = nil, nil, nil, nil
		for i := range maxPlaybooks {
			pid := id("p", i)
			cat[pid] = 60
			b.Playbooks = append(b.Playbooks, &wardenv1.EnabledPlaybook{
				PlaybookId: pid, AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L3, MaxActStepsPerHour: proto.Uint32(60),
			})
		}
		for i := range maxUnfreeze {
			b.Unfreeze = append(b.Unfreeze, id("u", i))
		}
		for i := range maxBackupUnits {
			b.BackupUnits = append(b.BackupUnits, unit("b", i))
		}
		for i := range maxAdminListedUnits {
			b.AdminListedUnits = append(b.AdminListedUnits, unit("a", i))
		}
	})
	cfg := cfgFor(ks)
	cfg.Catalog = cat
	if _, err := VerifyManifest(raw, cfg); err != nil {
		t.Fatalf("largest valid manifest refused: %v", err)
	}
	if len(raw) >= 20*1024 {
		t.Errorf("largest manifest is %d bytes, want under 20 KiB (§4.2)", len(raw))
	}
}

// TestCatalogSizeBound (§4.2, AC8): the largest valid catalog, 64 entries
// × 32 steps × 8 primitives with ids, versions and unit names of the
// greatest length and 4 renewal units, verifies and stays under 251 KiB,
// below MAX_CATALOG_BYTES.
func TestCatalogSizeBound(t *testing.T) {
	fx := newFixture(t)
	pad := func(prefix string, i, n int) string {
		s := fmt.Sprintf("%s%02d", prefix, i)
		return s + strings.Repeat("a", n-len(s))
	}
	// Unit names of 249 characters, the longest the pattern allows.
	unit := func(i int) string {
		s := fmt.Sprintf("u%02d", i)
		return s + strings.Repeat("x", 249-len(".service")-len(s)) + ".service"
	}
	entry := func(id string) *wardenv1.CatalogEntry {
		e := &wardenv1.CatalogEntry{
			PlaybookId: id, Version: "1.0.0-" + strings.Repeat("a", 26), Digest: randBytes(t, 32),
			MaxRisk: wardenv1.Risk_RISK_HIGH, AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L3,
			MaxActStepsPerHour: proto.Uint32(60),
			UnitCategories:     []wardenv1.UnitCategory{1, 2, 3},
		}
		for j := range 32 {
			e.Steps = append(e.Steps, &wardenv1.CatalogStep{
				StepId:            pad("s", j, 63),
				AllowedPrimitives: []wardenv1.Primitive{3, 4, 5, 6, 7, 8, 9, 10},
				RollbackKind:      wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE,
			})
		}
		return e
	}
	b := &wardenv1.CatalogBody{FormatVersion: 1, Sequence: 1<<63 - 1, PublishedAt: maxTime}
	for i := range 63 {
		b.Entries = append(b.Entries, entry(pad("p", i, 63)))
	}
	tls := entry("tls-cert-expiring") // sorts after every "p…" id
	for i := range 4 {
		tls.RenewalUnits = append(tls.RenewalUnits, unit(i))
	}
	b.Entries = append(b.Entries, tls)
	raw := fx.catalogRaw(t, marshalDet(t, b))
	c, err := VerifyCatalog(raw, fx.keyset(t, nil))
	if err != nil {
		t.Fatalf("largest valid catalog refused: %v", err)
	}
	if len(c.Body.GetEntries()) != 64 {
		t.Fatalf("decoded %d entries, want 64", len(c.Body.GetEntries()))
	}
	if len(raw) >= 251*1024 {
		t.Errorf("largest catalog is %d bytes, want under 251 KiB (§4.2)", len(raw))
	}
}
