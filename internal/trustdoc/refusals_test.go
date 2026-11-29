package trustdoc

// Refusal rows for every §4.1, §4.4 and §4.6 limit that the attack tables
// in keyset_test.go and manifest_test.go do not already cover (AC1, AC4,
// AC5, D1, D5). Each row asserts the exact Reason, so it proves that the
// rule under test refused the document, not an earlier check. No test here
// uses t.Parallel: VerifyKeyset and VerifyManifest move package counters
// that other tests read.

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

func wantReason(tb testing.TB, err error, code Code, reason string) {
	tb.Helper()
	var r *Rejection
	if !errors.As(err, &r) {
		tb.Fatalf("err = %v, want *Rejection %s", err, code)
	}
	if r.Code != code || r.Reason != reason {
		tb.Fatalf("refused with %s %q, want %s %q", r.Code, r.Reason, code, reason)
	}
}

func keyEntry(role wardenv1.KeyRole, pub []byte) *wardenv1.KeyEntry {
	return &wardenv1.KeyEntry{Role: role, PublicKey: pub, NotBefore: validFrom, NotAfter: validUntil}
}

func caEntry(fp []byte) *wardenv1.CaEntry {
	return &wardenv1.CaEntry{Fingerprint: fp, NotBefore: validFrom, NotAfter: validUntil}
}

// unknownCurveDER is a 91-byte P-256 SubjectPublicKeyInfo whose named-curve
// OID 1.2.840.10045.3.1.7 is changed to 1.2.840.10045.3.1.8: the right
// length, but not a P-256 key (§4.3, AC4).
func unknownCurveDER(tb testing.TB) []byte {
	tb.Helper()
	der := ecdsaDER(tb, elliptic.P256())
	oid := []byte{0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	i := bytes.Index(der, oid)
	if i < 0 || len(der) != releaseKeyDERLen {
		tb.Fatal("P-256 DER has no named-curve OID or is not 91 bytes")
	}
	der[i+len(oid)-1] = 0x08
	return der
}

type reasonRow[T any] struct {
	name, reason string
	build        func(t *testing.T, fx *fixture) T
}

func TestVerifyKeysetRefusalReasons(t *testing.T) {
	envR, manR := wardenv1.KeyRole_KEY_ROLE_ENVELOPE, wardenv1.KeyRole_KEY_ROLE_MANIFEST
	body := func(mut func(fx *fixture, b *wardenv1.KeysetBody)) func(*testing.T, *fixture) []byte {
		return mutKeyset(mut)
	}
	rows := []reasonRow[[]byte]{
		// Outer container (§4.1).
		{"not_a_signed_document", "malformed container", func(*testing.T, *fixture) []byte { return []byte{0xff} }},
		{"key_id_31_bytes", "key_id is not 32 bytes", func(t *testing.T, fx *fixture) []byte {
			kid, b, sig := validKeysetSig(t, fx)
			return wrap(kid[:31], b, sig)
		}},
		{"empty_body", "empty body", func(t *testing.T, fx *fixture) []byte {
			kid, _, sig := validKeysetSig(t, fx)
			return wrap(kid, nil, sig)
		}},
		// Header fields (§4.4 fields 2 and 3).
		{"sequence_0", "sequence out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) { b.Sequence = 0 })},
		{"signed_at_0", "signed_at out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) { b.SignedAt = 0 })},
		{"signed_at_2_pow_40", "signed_at out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) { b.SignedAt = maxTime + 1 })},
		// keys (§4.4 field 4, KeyEntry).
		{"one_key", "keys count out of range", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.Keys = []*wardenv1.KeyEntry{keyEntry(manR, fx.man.pub)}
		})},
		{"five_keys", "keys count out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			for range 3 {
				b.Keys = append(b.Keys, keyEntry(envR, newKey(t).pub))
			}
			sortKeyset(b)
		})},
		{"three_manifest_keys", "wrong number of keys for a role", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			for range 2 {
				b.Keys = append(b.Keys, keyEntry(manR, newKey(t).pub))
			}
			sortKeyset(b)
		})},
		{"key_role_unspecified", "key without a valid role", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.Keys[0].Role = wardenv1.KeyRole_KEY_ROLE_UNSPECIFIED
		})},
		{"key_role_3", "key without a valid role", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.Keys[0].Role = wardenv1.KeyRole(3)
		})},
		{"key_31_bytes", "key is not 32 bytes", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.Keys[0].PublicKey = b.Keys[0].PublicKey[:31]
		})},
		{"key_33_bytes", "key is not 32 bytes", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.Keys[0].PublicKey = append(bytes.Clone(b.Keys[0].PublicKey), 0)
			sortKeyset(b)
		})},
		{"key_duplicate_same_role", "keys not sorted or not distinct", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.Keys = append(b.Keys, keyEntry(envR, bytes.Clone(fx.env.pub)))
			sortKeyset(b)
		})},
		// controlplane_cas (§4.4 field 5, CaEntry).
		{"ca_count_0", "controlplane_cas count out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.ControlplaneCas = nil
		})},
		{"ca_count_3", "controlplane_cas count out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			for range 2 {
				b.ControlplaneCas = append(b.ControlplaneCas, caEntry(randBytes(t, 32)))
			}
			sortKeyset(b)
		})},
		{"ca_unsorted", "controlplane_cas not sorted or not distinct", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.ControlplaneCas = []*wardenv1.CaEntry{caEntry(bytes.Repeat([]byte{0x22}, 32)), caEntry(bytes.Repeat([]byte{0x11}, 32))}
		})},
		{"ca_two_equal_fingerprints", "controlplane_cas not sorted or not distinct", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.ControlplaneCas = append(b.ControlplaneCas, caEntry(bytes.Clone(fx.ca)))
		})},
		{"ca_fingerprint_31_bytes", "CA fingerprint is not 32 bytes", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.ControlplaneCas[0].Fingerprint = fx.ca[:31]
		})},
		{"ca_not_before_equals_not_after", "CA validity out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.ControlplaneCas[0].NotAfter = b.ControlplaneCas[0].NotBefore
		})},
		// release_keys (§4.4 field 6, §4.3).
		{"release_keys_0", "release_keys count out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.ReleaseKeys = nil
		})},
		{"release_keys_3", "release_keys count out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			for range 2 {
				b.ReleaseKeys = append(b.ReleaseKeys, ecdsaDER(t, elliptic.P256()))
			}
			sortKeyset(b)
		})},
		{"release_keys_unsorted", "release_keys not sorted or not distinct", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.ReleaseKeys = append(b.ReleaseKeys, ecdsaDER(t, elliptic.P256()))
			sortKeyset(b)
			b.ReleaseKeys[0], b.ReleaseKeys[1] = b.ReleaseKeys[1], b.ReleaseKeys[0]
		})},
		{"release_keys_two_equal", "release_keys not sorted or not distinct", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.ReleaseKeys = [][]byte{fx.rel, bytes.Clone(fx.rel)}
		})},
		{"release_key_90_bytes", "release key is not a canonical P-256 key", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.ReleaseKeys = [][]byte{fx.rel[:90]}
		})},
		{"release_key_91_bytes_unknown_curve", "release key is not a canonical P-256 key", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			b.ReleaseKeys = [][]byte{unknownCurveDER(t)}
		})},
		// Field 7 (R11a, R12, R13): the remaining cross-field and range cases.
		{"R12_checkpoint_equals_root_raw_hash", "checkpoint fingerprint equals another key or CA", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.AuditCheckpointKeys = []*wardenv1.CheckpointKeyEntry{cpEntry(rawID(fx.root.pub))}
		})},
		{"R12_checkpoint_equals_manifest_key_id", "checkpoint fingerprint equals another key or CA", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.AuditCheckpointKeys = []*wardenv1.CheckpointKeyEntry{cpEntry(rawID(fx.man.pub))}
		})},
		{"R12_checkpoint_equals_release_key_fingerprint", "checkpoint fingerprint equals another key or CA", body(func(fx *fixture, b *wardenv1.KeysetBody) {
			b.AuditCheckpointKeys = []*wardenv1.CheckpointKeyEntry{cpEntry(sha256Of(fx.rel))}
		})},
		{"checkpoint_validity_max_plus_1", "checkpoint validity out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			e := cpEntry(randBytes(t, 32))
			e.NotBefore, e.NotAfter = validFrom, validFrom+MaxKeyValidity+1
			b.AuditCheckpointKeys = []*wardenv1.CheckpointKeyEntry{e}
		})},
		{"checkpoint_not_after_2_pow_40", "checkpoint validity out of range", body(func(_ *fixture, b *wardenv1.KeysetBody) {
			e := cpEntry(randBytes(t, 32))
			e.NotBefore, e.NotAfter = maxTime-10, maxTime+1
			b.AuditCheckpointKeys = []*wardenv1.CheckpointKeyEntry{e}
		})},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			fx := newFixture(t)
			ks, err := VerifyKeyset(r.build(t, fx), fx.root.pub)
			if ks != nil {
				t.Fatal("refused keyset returned a non-nil *Keyset")
			}
			wantReason(t, err, CodeKeysetInvalid, r.reason)
		})
	}
}

// TestVerifyKeysetRootKeyLength: a root key file that did not hold a 32-byte
// Ed25519 key trusts nothing, even for a correctly signed keyset.
func TestVerifyKeysetRootKeyLength(t *testing.T) {
	fx := newFixture(t)
	raw := fx.keysetDoc(t, nil)
	for _, n := range []int{0, 31, 33} {
		root := append(bytes.Clone(fx.root.pub), 0)[:n]
		ks, err := VerifyKeyset(raw, root)
		if ks != nil {
			t.Fatalf("root %d bytes: non-nil *Keyset", n)
		}
		wantReason(t, err, CodeKeysetInvalid, "root key is not an Ed25519 public key")
	}
}

func TestVerifyManifestRefusalReasons(t *testing.T) {
	type doc struct {
		raw []byte
		cfg ManifestConfig
	}
	l1 := wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L1
	body := func(mut func(*wardenv1.ManifestBody)) func(*testing.T, *fixture) doc {
		return func(t *testing.T, fx *fixture) doc {
			raw, cfg := mutManifest(mut)(t, fx)
			return doc{raw, cfg}
		}
	}
	withCfg := func(mut func(*ManifestConfig)) func(*testing.T, *fixture) doc {
		return func(t *testing.T, fx *fixture) doc {
			cfg := cfgFor(fx.keyset(t, nil))
			mut(&cfg)
			return doc{fx.manifestDoc(t, nil), cfg}
		}
	}
	outer := func(edit func(kid, body, sig []byte) []byte) func(*testing.T, *fixture) doc {
		return func(t *testing.T, fx *fixture) doc {
			b := marshalDet(t, manifestBody())
			return doc{edit(rawID(fx.man.pub), b, sign(fx.man, litDomainManifest, b)), cfgFor(fx.keyset(t, nil))}
		}
	}
	ids := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("pb-%03d", i)
		}
		return out
	}
	rows := []reasonRow[doc]{
		// Verifier state (D5: "any manifest while the trust state is unavailable").
		{"config_without_clock", "trust state unavailable", withCfg(func(c *ManifestConfig) { c.Now = nil })},
		{"config_server_id_uppercase", "trust state unavailable", withCfg(func(c *ManifestConfig) { c.ServerID = strings.ToUpper(serverA) })},
		// Outer container (§4.1).
		{"not_a_signed_document", "malformed container", func(t *testing.T, fx *fixture) doc {
			return doc{[]byte{0xff}, cfgFor(fx.keyset(t, nil))}
		}},
		{"key_id_31_bytes", "key_id is not 32 bytes", outer(func(kid, b, sig []byte) []byte { return wrap(kid[:31], b, sig) })},
		{"empty_body", "empty body", outer(func(kid, _, sig []byte) []byte { return wrap(kid, nil, sig) })},
		{"signature_65_bytes", "signature is not 64 bytes", outer(func(kid, b, sig []byte) []byte { return wrap(kid, b, append(sig, 0)) })},
		{"bit_flip_in_signature", "bad signature", outer(func(kid, b, sig []byte) []byte {
			s := bytes.Clone(sig)
			s[0] ^= 1
			return wrap(kid, b, s)
		})},
		// Header fields (§4.6 fields 1–4).
		{"format_version_2", "unsupported format_version", body(func(b *wardenv1.ManifestBody) { b.FormatVersion = 2 })},
		{"sequence_0", "sequence out of range", body(func(b *wardenv1.ManifestBody) { b.Sequence = 0 })},
		{"sequence_2_pow_63", "sequence out of range", body(func(b *wardenv1.ManifestBody) { b.Sequence = math.MaxInt64 + 1 })},
		{"no_issue_time", "issued_at out of range", body(func(b *wardenv1.ManifestBody) { b.IssuedAt = 0 })},
		{"issued_at_2_pow_40", "issued_at out of range", body(func(b *wardenv1.ManifestBody) { b.IssuedAt = maxTime + 1 })},
		{"post_recovery_25_bytes", "post_recovery is neither empty nor 24 bytes", body(func(b *wardenv1.ManifestBody) {
			b.PostRecovery = bytes.Repeat([]byte{0x5a}, 25)
		})},
		// playbooks (§4.6 field 6, EnabledPlaybook).
		{"65_playbooks", "too many playbooks", body(func(b *wardenv1.ManifestBody) {
			b.Playbooks = nil
			for _, id := range ids(65) {
				b.Playbooks = append(b.Playbooks, &wardenv1.EnabledPlaybook{PlaybookId: id, AutonomyCeiling: l1})
			}
		})},
		{"playbooks_unsorted", "playbook id malformed, unsorted or duplicated", body(func(b *wardenv1.ManifestBody) {
			b.Playbooks[0], b.Playbooks[1] = b.Playbooks[1], b.Playbooks[0]
		})},
		{"playbook_duplicated", "playbook id malformed, unsorted or duplicated", body(func(b *wardenv1.ManifestBody) {
			b.Playbooks[1].PlaybookId = b.Playbooks[0].PlaybookId
		})},
		{"playbook_id_uppercase", "playbook id malformed, unsorted or duplicated", body(func(b *wardenv1.ManifestBody) {
			b.Playbooks[0].PlaybookId = "Disk-cleanup"
		})},
		{"playbook_id_path_traversal", "playbook id malformed, unsorted or duplicated", body(func(b *wardenv1.ManifestBody) {
			b.Playbooks[0].PlaybookId = "../disk-cleanup"
		})},
		{"autonomy_ceiling_unspecified", "invalid autonomy_ceiling", body(func(b *wardenv1.ManifestBody) {
			b.Playbooks[0].AutonomyCeiling = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_UNSPECIFIED
		})},
		{"no_installed_catalog", "no installed catalog", withCfg(func(c *ManifestConfig) { c.Catalog = nil })},
		{"steps_per_hour_0", "max_act_steps_per_hour out of range", body(func(b *wardenv1.ManifestBody) {
			b.Playbooks[0].MaxActStepsPerHour = proto.Uint32(0)
		})},
		// unfreeze (§4.6 field 7).
		{"unfreeze_65", "malformed unfreeze list", body(func(b *wardenv1.ManifestBody) { b.Unfreeze = ids(65) })},
		{"unfreeze_unsorted", "malformed unfreeze list", body(func(b *wardenv1.ManifestBody) {
			b.Unfreeze = []string{"service-recover", "disk-cleanup"}
		})},
		{"unfreeze_bad_id", "malformed unfreeze list", body(func(b *wardenv1.ManifestBody) { b.Unfreeze = []string{"disk cleanup"} })},
		// Unit lists (§4.6 fields 8 and 9).
		{"backup_unit_dot_dot", "malformed backup_units list", body(func(b *wardenv1.ManifestBody) {
			b.BackupUnits = []string{"a..b.service"}
		})},
		{"backup_units_unsorted", "malformed backup_units list", body(func(b *wardenv1.ManifestBody) {
			b.BackupUnits = []string{"backup-z.service", "backup-a.service"}
		})},
		{"admin_listed_33", "malformed admin_listed_units list", body(func(b *wardenv1.ManifestBody) {
			b.AdminListedUnits = nil
			for _, id := range ids(33) {
				b.AdminListedUnits = append(b.AdminListedUnits, id+".service")
			}
		})},
		{"admin_listed_not_a_service", "malformed admin_listed_units list", body(func(b *wardenv1.ManifestBody) {
			b.AdminListedUnits = []string{"nginx.socket"}
		})},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			fx := newFixture(t)
			d := r.build(t, fx)
			m, err := VerifyManifest(d.raw, d.cfg)
			if m != nil {
				t.Fatal("refused manifest returned a non-nil *Manifest")
			}
			wantReason(t, err, CodeManifestInvalid, r.reason)
		})
	}
}

// TestRejectionCarriesNoDocumentBytes: a refusal is logged before anyone
// knows who sent the document, so its text is the code and the fixed
// reason only, never a value from the document (cf. action-envelope R31).
func TestRejectionCarriesNoDocumentBytes(t *testing.T) {
	fx := newFixture(t)
	const planted = "zz-planted-id"
	raw := fx.manifestDoc(t, func(b *wardenv1.ManifestBody) {
		b.Playbooks = append(b.Playbooks, &wardenv1.EnabledPlaybook{PlaybookId: planted,
			AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L1})
	})
	_, err := VerifyManifest(raw, cfgFor(fx.keyset(t, nil)))
	wantReason(t, err, CodeManifestInvalid, "playbook not in the installed catalog")
	if got, want := err.Error(), "MANIFEST_INVALID: playbook not in the installed catalog"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if strings.Contains(err.Error(), planted) {
		t.Error("Error() contains a value from the document")
	}
}

func sha256Of(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}
