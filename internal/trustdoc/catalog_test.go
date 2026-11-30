package trustdoc

// Catalog verifier tests (issue #85; signing-and-updates R3–R7, R10, R15,
// R23, R24, §4.1, §4.2, §4.5, AC1, AC3, AC6, AC8). Every key is generated
// at runtime; fixed key-shaped bytes are built with bytes.Repeat. Rows
// assert the code and the package counters, never the reason text. No test
// here uses t.Parallel: VerifyCatalog moves package counters that other
// tests read.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"
	"math"
	"math/big"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// The installed catalog is what the manifest check consults.
var _ Catalog = (*VerifiedCatalog)(nil)

// Written out independently of DomainCatalog (see helpers_test.go).
const litDomainCatalog = "warden/v1/playbook-catalog\x00"

const (
	rkNA   = wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE
	rkInv  = wardenv1.RollbackKind_ROLLBACK_KIND_INVERSE
	rkNone = wardenv1.RollbackKind_ROLLBACK_KIND_NONE_NEEDED
	rkHK   = wardenv1.RollbackKind_ROLLBACK_KIND_HOUSEKEEPING
	rkImp  = wardenv1.RollbackKind_ROLLBACK_KIND_IMPOSSIBLE

	ucWeb   = wardenv1.UnitCategory_UNIT_CATEGORY_WEB
	ucDB    = wardenv1.UnitCategory_UNIT_CATEGORY_DATABASE
	ucAdmin = wardenv1.UnitCategory_UNIT_CATEGORY_ADMIN_LISTED
	ucAll   = wardenv1.UnitCategory_UNIT_CATEGORY_ALL

	lvlL1 = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L1
	lvlL2 = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2
	lvlL3 = wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L3
)

// fixedKind is the executor's fixed rollback kind per primitive
// (typed-action-catalog §4.4), written out independently of the
// implementation. P1–P10 are read primitives; P20 was removed.
var fixedKind = map[wardenv1.Primitive]wardenv1.RollbackKind{
	1: rkNA, 2: rkNA, 3: rkNA, 4: rkNA, 5: rkNA, 6: rkNA, 7: rkNA, 8: rkNA, 9: rkNA, 10: rkNA,
	11: rkNone, 12: rkNone, 13: rkNone, 14: rkNone, 21: rkNone,
	15: rkInv,
	16: rkImp, 22: rkImp,
	17: rkHK, 18: rkHK, 19: rkHK,
}

func step(id string, rk wardenv1.RollbackKind, ps ...wardenv1.Primitive) *wardenv1.CatalogStep {
	return &wardenv1.CatalogStep{StepId: id, AllowedPrimitives: ps, RollbackKind: rk}
}

// catalogBody is a valid, canonically sorted catalog of three entries that
// matches testCatalog(): disk-cleanup allows 10 act steps per hour,
// service-recover omits the field (3).
func catalogBody() *wardenv1.CatalogBody {
	return &wardenv1.CatalogBody{
		FormatVersion: 1,
		Sequence:      1,
		PublishedAt:   fakeNow - 10,
		Entries: []*wardenv1.CatalogEntry{
			{
				PlaybookId: "disk-cleanup", Version: "1.4.0", Digest: bytes.Repeat([]byte{0x61}, 32),
				Steps:   []*wardenv1.CatalogStep{step("check", rkNA, 1, 2), step("clean", rkHK, 17)},
				MaxRisk: wardenv1.Risk_RISK_MEDIUM, AutonomyCeiling: lvlL2, MaxActStepsPerHour: proto.Uint32(10),
			},
			{
				PlaybookId: "service-recover", Version: "2.0.1-rc.1", Digest: bytes.Repeat([]byte{0x62}, 32),
				Steps:   []*wardenv1.CatalogStep{step("restart", rkNone, 11, 12), step("status", rkNA, 3)},
				MaxRisk: wardenv1.Risk_RISK_LOW, AutonomyCeiling: lvlL2,
				UnitCategories: []wardenv1.UnitCategory{ucWeb, ucDB},
			},
			{
				PlaybookId: "tls-cert-expiring", Version: "1.0.0", Digest: bytes.Repeat([]byte{0x63}, 32),
				Steps:   []*wardenv1.CatalogStep{step("inspect", rkNA, 5), step("reload", rkNone, 13)},
				MaxRisk: wardenv1.Risk_RISK_LOW, AutonomyCeiling: lvlL1,
				UnitCategories: []wardenv1.UnitCategory{ucWeb},
				RenewalUnits:   []string{"certbot-renew.service"},
			},
		},
	}
}

// p256ID is the release key id: SHA-256 of the DER SubjectPublicKeyInfo.
func p256ID(tb testing.TB, k *ecdsa.PrivateKey) []byte {
	tb.Helper()
	sum := sha256.Sum256(p256DER(tb, k))
	return sum[:]
}

// signP256 is ECDSA P-256 ASN.1 over SHA-256(domain || body) (R6).
func signP256(tb testing.TB, k *ecdsa.PrivateKey, domain string, body []byte) []byte {
	tb.Helper()
	h := sha256.Sum256(message(domain, body))
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		tb.Fatalf("ecdsa sign: %v", err)
	}
	return sig
}

func catalogSigned(tb testing.TB, k *ecdsa.PrivateKey, domain string, body []byte) []byte {
	tb.Helper()
	return wrap(p256ID(tb, k), body, signP256(tb, k, domain, body))
}

func (fx *fixture) catalogRaw(tb testing.TB, body []byte) []byte {
	tb.Helper()
	return catalogSigned(tb, fx.relKey, litDomainCatalog, body)
}

func (fx *fixture) catalogDoc(tb testing.TB, mut func(*wardenv1.CatalogBody)) []byte {
	tb.Helper()
	b := catalogBody()
	if mut != nil {
		mut(b)
	}
	return fx.catalogRaw(tb, marshalDet(tb, b))
}

// withSecondRelease adds k as a second release key to the keyset.
func withSecondRelease(tb testing.TB, k *ecdsa.PrivateKey) func(*wardenv1.KeysetBody) {
	return func(b *wardenv1.KeysetBody) {
		b.ReleaseKeys = append(b.ReleaseKeys, p256DER(tb, k))
		sortKeyset(b)
	}
}

// catalogWire encodes b by hand so a row can add raw bytes at one depth:
// hdr after fields 1–3 of the body, ent at the end of entry ei, stp at the
// end of step si of entry ei. With all three nil it equals the
// deterministic encoding (checked by TestCatalogWireHelper).
func catalogWire(tb testing.TB, b *wardenv1.CatalogBody, hdr []byte, ei int, ent []byte, si int, stp []byte) []byte {
	tb.Helper()
	head := proto.Clone(b).(*wardenv1.CatalogBody)
	head.Entries = nil
	out := append(marshalDet(tb, head), hdr...)
	for i, e := range b.GetEntries() {
		front := &wardenv1.CatalogEntry{PlaybookId: e.PlaybookId, Version: e.Version, Digest: e.Digest}
		back := proto.Clone(e).(*wardenv1.CatalogEntry)
		back.PlaybookId, back.Version, back.Digest, back.Steps = "", "", nil, nil
		eb := marshalDet(tb, front)
		for j, s := range e.GetSteps() {
			sb := marshalDet(tb, s)
			if i == ei && j == si {
				sb = append(sb, stp...)
			}
			eb = fBytes(eb, 4, sb)
		}
		eb = append(eb, marshalDet(tb, back)...)
		if i == ei {
			eb = append(eb, ent...)
		}
		out = fBytes(out, 4, eb)
	}
	return out
}

func TestCatalogWireHelper(t *testing.T) {
	if !bytes.Equal(catalogWire(t, catalogBody(), nil, -1, nil, -1, nil), marshalDet(t, catalogBody())) {
		t.Fatal("catalogWire without edits differs from the deterministic encoding")
	}
}

// padCatalogTo appends one unknown bytes field to body so that the signed
// catalog is exactly n bytes. ECDSA signatures vary in length, so it signs
// until the signature has the length the padding assumed.
func (fx *fixture) padCatalogTo(tb testing.TB, body []byte, n int) []byte {
	tb.Helper()
	kid := p256ID(tb, fx.relKey)
	for _, sigLen := range []int{71, 70, 72} {
		for k := max(0, n-len(body)-256); k <= n; k++ {
			padded := fBytes(bytes.Clone(body), 100, make([]byte, k))
			size := len(wrap(kid, padded, make([]byte, sigLen)))
			if size > n {
				break
			}
			if size < n {
				continue
			}
			for range 256 {
				if sig := signP256(tb, fx.relKey, litDomainCatalog, padded); len(sig) == sigLen {
					return wrap(kid, padded, sig)
				}
			}
		}
	}
	tb.Fatalf("cannot pad catalog to %d bytes", n)
	return nil
}

func genEntries(n int) []*wardenv1.CatalogEntry {
	base := catalogBody().Entries[0]
	out := make([]*wardenv1.CatalogEntry, n)
	for i := range n {
		e := proto.Clone(base).(*wardenv1.CatalogEntry)
		e.PlaybookId = fmt.Sprintf("pb-%02d", i)
		out[i] = e
	}
	return out
}

func TestVerifyCatalogAccepts(t *testing.T) {
	fx := newFixture(t)
	body := marshalDet(t, catalogBody())
	raw := fx.catalogRaw(t, body)
	c, err := VerifyCatalog(raw, fx.keyset(t, nil))
	if err != nil {
		t.Fatalf("valid catalog refused: %v", err)
	}
	if !bytes.Equal(c.KeyID[:], p256ID(t, fx.relKey)) {
		t.Errorf("KeyID = %x, want SHA-256 of the release key's DER SPKI", c.KeyID)
	}
	if c.Hash != sha256.Sum256(message(litDomainCatalog, body)) {
		t.Error("Hash is not SHA-256(DOMAIN || 0x00 || body) (R7)")
	}
	if c.Sequence() != 1 {
		t.Errorf("Sequence = %d, want 1", c.Sequence())
	}
	for id, want := range map[string]uint32{"disk-cleanup": 10, "service-recover": 3, "tls-cert-expiring": 3} {
		if got, ok := c.MaxActStepsPerHour(id); !ok || got != want {
			t.Errorf("MaxActStepsPerHour(%q) = %d, %v; want %d, true", id, got, ok, want)
		}
	}
	if got, ok := c.MaxActStepsPerHour("not-installed"); ok || got != 0 {
		t.Errorf("MaxActStepsPerHour(unknown) = %d, %v; want 0, false", got, ok)
	}
	// The decoded body is the verifier's own copy (R3).
	for i := range raw {
		raw[i] = 0
	}
	if !proto.Equal(c.Body, catalogBody()) {
		t.Errorf("Body = %v, want the signed body, also after raw is overwritten", c.Body)
	}
}

// TestVerifyCatalogBoundariesAccepted: the inclusive edges of §4.5, the
// R24 combinations that are allowed, and both release keys (AC6, AC8).
func TestVerifyCatalogBoundariesAccepted(t *testing.T) {
	k2 := newP256(t)
	cases := []struct {
		name  string
		build func(t *testing.T, fx *fixture) ([]byte, *Keyset)
		check func(t *testing.T, c *VerifiedCatalog)
	}{
		{name: "sequence_2_pow_63_minus_1", build: mutCatalog(func(b *wardenv1.CatalogBody) { b.Sequence = math.MaxInt64 }),
			check: func(t *testing.T, c *VerifiedCatalog) {
				if c.Sequence() != math.MaxInt64 {
					t.Errorf("Sequence = %d", c.Sequence())
				}
			}},
		{name: "published_at_1", build: mutCatalog(func(b *wardenv1.CatalogBody) { b.PublishedAt = 1 })},
		{name: "published_at_2_pow_40_minus_1", build: mutCatalog(func(b *wardenv1.CatalogBody) { b.PublishedAt = maxTime })},
		{name: "max_act_1", build: mutCatalog(func(b *wardenv1.CatalogBody) { b.Entries[0].MaxActStepsPerHour = proto.Uint32(1) }),
			check: wantMaxAct("disk-cleanup", 1)},
		{name: "max_act_60", build: mutCatalog(func(b *wardenv1.CatalogBody) { b.Entries[0].MaxActStepsPerHour = proto.Uint32(60) }),
			check: wantMaxAct("disk-cleanup", 60)},
		{name: "max_act_absent_is_3", build: mutCatalog(func(b *wardenv1.CatalogBody) { b.Entries[0].MaxActStepsPerHour = nil }),
			check: wantMaxAct("disk-cleanup", 3)},
		{name: "p15_inverse", build: mutCatalog(func(b *wardenv1.CatalogBody) { b.Entries[0].Steps[1] = step("clean", rkInv, 15) })},
		{name: "impossible_steps_at_L2", build: mutCatalog(func(b *wardenv1.CatalogBody) {
			b.Entries[0].Steps[1] = step("clean", rkImp, 16, 22)
		})},
		{name: "unit_category_all_alone", build: mutCatalog(func(b *wardenv1.CatalogBody) {
			b.Entries[1].UnitCategories = []wardenv1.UnitCategory{ucAll}
		})},
		{name: "four_renewal_units_on_tls_cert_expiring", build: mutCatalog(func(b *wardenv1.CatalogBody) {
			b.Entries[2].RenewalUnits = []string{"a.service", "b.service", "certbot@x.service", "d.service"}
		})},
		{name: "keyset_k1_k2_signed_by_k1", build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			return fx.catalogDoc(t, nil), fx.keyset(t, withSecondRelease(t, k2))
		}},
		{name: "keyset_k1_k2_signed_by_k2", build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			return catalogSigned(t, k2, litDomainCatalog, marshalDet(t, catalogBody())), fx.keyset(t, withSecondRelease(t, k2))
		}, check: func(t *testing.T, c *VerifiedCatalog) {
			if !bytes.Equal(c.KeyID[:], p256ID(t, k2)) {
				t.Errorf("KeyID = %x, want K2's fingerprint", c.KeyID)
			}
		}},
		{name: "signature_72_bytes", build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			body := marshalDet(t, catalogBody())
			for range 512 {
				if sig := signP256(t, fx.relKey, litDomainCatalog, body); len(sig) == 72 {
					return wrap(p256ID(t, fx.relKey), body, sig), fx.keyset(t, nil)
				}
			}
			t.Fatal("no 72-byte signature in 512 tries")
			return nil, nil
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := newFixture(t)
			raw, ks := c.build(t, fx)
			got, err := VerifyCatalog(raw, ks)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if c.check != nil {
				c.check(t, got)
			}
		})
	}
}

func wantMaxAct(id string, want uint32) func(*testing.T, *VerifiedCatalog) {
	return func(t *testing.T, c *VerifiedCatalog) {
		t.Helper()
		if got, ok := c.MaxActStepsPerHour(id); !ok || got != want {
			t.Errorf("MaxActStepsPerHour(%q) = %d, %v; want %d, true", id, got, ok, want)
		}
	}
}

// TestVerifyCatalogHighAndLowS (AC3, R7): VerifyASN1 accepts both s and
// n − s; both forms are the same document, so the hash is the same.
func TestVerifyCatalogHighAndLowS(t *testing.T) {
	fx := newFixture(t)
	ks := fx.keyset(t, nil)
	body := marshalDet(t, catalogBody())
	sig := signP256(t, fx.relKey, litDomainCatalog, body)
	var es struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(sig, &es); err != nil || len(rest) != 0 {
		t.Fatalf("parse signature: %v", err)
	}
	es.S = new(big.Int).Sub(elliptic.P256().Params().N, es.S)
	other, err := asn1.Marshal(es)
	if err != nil {
		t.Fatalf("marshal n - s: %v", err)
	}
	kid := p256ID(t, fx.relKey)
	a, err := VerifyCatalog(wrap(kid, body, sig), ks)
	if err != nil {
		t.Fatalf("s form refused: %v", err)
	}
	b, err := VerifyCatalog(wrap(kid, body, other), ks)
	if err != nil {
		t.Fatalf("n - s form refused: %v", err)
	}
	if a.Hash != b.Hash {
		t.Error("s and n - s forms give different document hashes (R7 excludes the signature)")
	}
}

// catalogAttack is one refused row. preVerify: refused before
// ecdsa.VerifyASN1 ran. verified: VerifyASN1 ran. noDecode: the body was
// never decoded. decoded: the body was decoded, so the signature passed
// and a body rule refused it.
type catalogAttack struct {
	name                                   string
	build                                  func(t *testing.T, fx *fixture) ([]byte, *Keyset)
	preVerify, verified, noDecode, decoded bool
}

func mutCatalog(mut func(*wardenv1.CatalogBody)) func(*testing.T, *fixture) ([]byte, *Keyset) {
	return func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
		return fx.catalogDoc(t, mut), fx.keyset(t, nil)
	}
}

// bodyRow is a correctly signed catalog whose body breaks one rule.
func bodyRow(name string, mut func(*wardenv1.CatalogBody)) catalogAttack {
	return catalogAttack{name: name, verified: true, decoded: true, build: mutCatalog(mut)}
}

// wireRow is a correctly signed catalog whose body bytes are edited by hand.
func wireRow(name string, mut func(*wardenv1.CatalogBody), hdr []byte, ei int, ent []byte, si int, stp []byte) catalogAttack {
	return catalogAttack{name: name, verified: true, decoded: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
		b := catalogBody()
		if mut != nil {
			mut(b)
		}
		return fx.catalogRaw(t, catalogWire(t, b, hdr, ei, ent, si, stp)), fx.keyset(t, nil)
	}}
}

// signedParts returns the parts of a valid catalog document.
func signedParts(t *testing.T, fx *fixture) (kid, body, sig []byte) {
	body = marshalDet(t, catalogBody())
	return p256ID(t, fx.relKey), body, signP256(t, fx.relKey, litDomainCatalog, body)
}

func flipLast(b []byte) []byte {
	out := bytes.Clone(b)
	out[len(out)-1] ^= 0x01
	return out
}

func catalogAttacks() []catalogAttack {
	valid := func(t *testing.T, fx *fixture) ([]byte, *Keyset) { return fx.catalogDoc(t, nil), fx.keyset(t, nil) }
	parts := func(edit func(t *testing.T, fx *fixture, kid, body, sig []byte) []byte) func(*testing.T, *fixture) ([]byte, *Keyset) {
		return func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			kid, body, sig := signedParts(t, fx)
			return edit(t, fx, kid, body, sig), fx.keyset(t, nil)
		}
	}
	unknown := fVarint(nil, 99, 1)
	return []catalogAttack{
		// Trust state, signer and signature (R6, R10, R15, §4.1, AC3, AC6).
		{name: "nil_keyset", preVerify: true, noDecode: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			raw, _ := valid(t, fx)
			return raw, nil
		}},
		{name: "key_id_bit_flip", preVerify: true, noDecode: true, build: parts(func(_ *testing.T, _ *fixture, kid, body, sig []byte) []byte {
			return wrap(flipLast(kid), body, sig)
		})},
		{name: "p256_key_not_in_keyset", preVerify: true, noDecode: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			return catalogSigned(t, newP256(t), litDomainCatalog, marshalDet(t, catalogBody())), fx.keyset(t, nil)
		}},
		{name: "k1_catalog_after_keyset_with_only_k2", preVerify: true, noDecode: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			k2 := newP256(t)
			return fx.catalogDoc(t, nil), fx.keyset(t, func(b *wardenv1.KeysetBody) { b.ReleaseKeys = [][]byte{p256DER(t, k2)} })
		}},
		{name: "signed_by_envelope_role_ed25519_key", preVerify: true, noDecode: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			body := marshalDet(t, catalogBody())
			return wrap(spkiID(t, fx.env.pub), body, sign(fx.env, litDomainCatalog, body)), fx.keyset(t, nil)
		}},
		{name: "signature_7_bytes", preVerify: true, noDecode: true, build: parts(func(_ *testing.T, _ *fixture, kid, body, _ []byte) []byte {
			return wrap(kid, body, bytes.Repeat([]byte{0x30}, 7))
		})},
		{name: "signature_73_bytes", preVerify: true, noDecode: true, build: parts(func(_ *testing.T, _ *fixture, kid, body, _ []byte) []byte {
			return wrap(kid, body, bytes.Repeat([]byte{0x30}, 73))
		})},
		{name: "signed_under_manifest_domain", verified: true, noDecode: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			return catalogSigned(t, fx.relKey, litDomainManifest, marshalDet(t, catalogBody())), fx.keyset(t, nil)
		}},
		{name: "body_bit_flip", verified: true, noDecode: true, build: parts(func(_ *testing.T, _ *fixture, kid, body, sig []byte) []byte {
			return wrap(kid, flipLast(body), sig)
		})},
		{name: "signature_bit_flip", verified: true, noDecode: true, build: parts(func(_ *testing.T, _ *fixture, kid, body, sig []byte) []byte {
			return wrap(kid, body, flipLast(sig))
		})},
		// Raw size limit before parsing (R3, §4.2, AC1).
		{name: "size_limit_plus_1", preVerify: true, noDecode: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			return fx.padCatalogTo(t, marshalDet(t, catalogBody()), MaxCatalogBytes+1), fx.keyset(t, nil)
		}},
		// Exactly the limit passes the size check and the signature; only
		// the padding's unknown field refuses it.
		{name: "size_limit_exact_reaches_body_decode", verified: true, decoded: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			return fx.padCatalogTo(t, marshalDet(t, catalogBody()), MaxCatalogBytes), fx.keyset(t, nil)
		}},
		// Strict decode at every depth (R4, AC1).
		{name: "unknown_field_body", verified: true, decoded: true, build: func(t *testing.T, fx *fixture) ([]byte, *Keyset) {
			return fx.catalogRaw(t, append(marshalDet(t, catalogBody()), unknown...)), fx.keyset(t, nil)
		}},
		wireRow("unknown_field_entry", nil, nil, 1, unknown, -1, nil),
		wireRow("unknown_field_step", nil, nil, 1, nil, 1, unknown),
		wireRow("duplicate_published_at_body", nil, fVarint(nil, 3, uint64(fakeNow-10)), -1, nil, -1, nil),
		wireRow("wire_type_mismatch_body", func(b *wardenv1.CatalogBody) { b.PublishedAt = 0 },
			fBytes(nil, 3, []byte{0x01}), -1, nil, -1, nil),
		// CatalogBody limits (§4.5).
		bodyRow("format_version_2", func(b *wardenv1.CatalogBody) { b.FormatVersion = 2 }),
		bodyRow("sequence_0", func(b *wardenv1.CatalogBody) { b.Sequence = 0 }),
		bodyRow("sequence_2_pow_63", func(b *wardenv1.CatalogBody) { b.Sequence = 1 << 63 }),
		bodyRow("published_at_0", func(b *wardenv1.CatalogBody) { b.PublishedAt = 0 }),
		bodyRow("entries_65", func(b *wardenv1.CatalogBody) { b.Entries = genEntries(65) }),
		bodyRow("entries_unsorted", func(b *wardenv1.CatalogBody) { b.Entries[0], b.Entries[1] = b.Entries[1], b.Entries[0] }),
		// CatalogEntry limits.
		bodyRow("version_build_metadata", func(b *wardenv1.CatalogBody) { b.Entries[0].Version = "1.4.0+build.7" }),
		bodyRow("digest_31_bytes", func(b *wardenv1.CatalogBody) { b.Entries[0].Digest = bytes.Repeat([]byte{0x61}, 31) }),
		bodyRow("steps_0", func(b *wardenv1.CatalogBody) { b.Entries[0].Steps = nil }),
		bodyRow("max_risk_unspecified", func(b *wardenv1.CatalogBody) { b.Entries[0].MaxRisk = 0 }),
		bodyRow("max_act_0", func(b *wardenv1.CatalogBody) { b.Entries[0].MaxActStepsPerHour = proto.Uint32(0) }),
		bodyRow("max_act_61", func(b *wardenv1.CatalogBody) { b.Entries[0].MaxActStepsPerHour = proto.Uint32(61) }),
		bodyRow("unit_category_5", func(b *wardenv1.CatalogBody) {
			b.Entries[1].UnitCategories = []wardenv1.UnitCategory{ucWeb, 5}
		}),
		bodyRow("renewal_unit_dot_dot", func(b *wardenv1.CatalogBody) {
			b.Entries[2].RenewalUnits = []string{"a..b.service"}
		}),
		// Concrete unit names only; a template is refused (Nofal, 2026-11-30, #86).
		bodyRow("renewal_unit_template", func(b *wardenv1.CatalogBody) {
			b.Entries[2].RenewalUnits = []string{"certbot@.service"}
		}),
		// R24 and allowed_primitives (§4.5 CatalogStep, AC8).
		bodyRow("step_mixes_read_p3_and_act_p11", func(b *wardenv1.CatalogBody) { b.Entries[1].Steps[0] = step("restart", rkNone, 3, 11) }),
		bodyRow("none_needed_allows_p16_process_signal", func(b *wardenv1.CatalogBody) { b.Entries[0].Steps[1] = step("clean", rkNone, 16) }),
		bodyRow("read_step_rollback_inverse", func(b *wardenv1.CatalogBody) { b.Entries[0].Steps[0] = step("check", rkInv, 1, 2) }),
		bodyRow("primitive_0", func(b *wardenv1.CatalogBody) { b.Entries[0].Steps[0] = step("check", rkNA, 0, 1) }),
		bodyRow("primitive_20_removed", func(b *wardenv1.CatalogBody) { b.Entries[0].Steps[1] = step("clean", rkHK, 17, 20) }),
		bodyRow("allowed_primitives_9", func(b *wardenv1.CatalogBody) {
			b.Entries[0].Steps[0] = step("check", rkNA, 1, 2, 3, 4, 5, 6, 7, 8, 9)
		}),
		bodyRow("impossible_step_at_L3", func(b *wardenv1.CatalogBody) {
			b.Entries[0].Steps[1] = step("clean", rkImp, 16)
			b.Entries[0].AutonomyCeiling = lvlL3
		}),
		bodyRow("unit_category_all_with_web", func(b *wardenv1.CatalogBody) {
			b.Entries[1].UnitCategories = []wardenv1.UnitCategory{ucWeb, ucAll}
		}),
		bodyRow("renewal_units_on_web_server_down", func(b *wardenv1.CatalogBody) {
			e := proto.Clone(b.Entries[1]).(*wardenv1.CatalogEntry)
			e.PlaybookId, e.RenewalUnits = "web-server-down", []string{"nginx.service"}
			b.Entries = append(b.Entries, e)
		}),
	}
}

func TestVerifyCatalogAttacks(t *testing.T) {
	for _, r := range catalogAttacks() {
		t.Run(r.name, func(t *testing.T) {
			fx := newFixture(t)
			raw, ks := r.build(t, fx)
			verifies, decodes := signatureVerifies.Load(), bodyDecodes.Load()
			c, err := VerifyCatalog(raw, ks)
			wantRejected(t, c, err, CodeCatalogInvalid)
			if r.preVerify && signatureVerifies.Load() != verifies {
				t.Error("ecdsa.VerifyASN1 ran; the rule must refuse before verification")
			}
			if r.verified && signatureVerifies.Load() == verifies {
				t.Error("ecdsa.VerifyASN1 did not run; an earlier check refused the row")
			}
			if r.noDecode && bodyDecodes.Load() != decodes {
				t.Error("body was decoded before the signature verified")
			}
			if r.decoded && bodyDecodes.Load() == decodes {
				t.Error("body was not decoded; the row was refused before the rule under test")
			}
		})
	}
}

// TestVerifiedCatalogServesManifest: a verified catalog is what
// VerifyManifest consults (§4.6, action-envelope R40).
func TestVerifiedCatalogServesManifest(t *testing.T) {
	fx := newFixture(t)
	ks := fx.keyset(t, nil)
	full, err := VerifyCatalog(fx.catalogDoc(t, nil), ks)
	if err != nil {
		t.Fatalf("catalog refused: %v", err)
	}
	cfg := cfgFor(ks)
	cfg.Catalog = full
	if _, err := VerifyManifest(fx.manifestDoc(t, nil), cfg); err != nil {
		t.Fatalf("manifest refused with a catalog holding its playbooks: %v", err)
	}
	lacking, err := VerifyCatalog(fx.catalogDoc(t, func(b *wardenv1.CatalogBody) {
		b.Entries = []*wardenv1.CatalogEntry{b.Entries[0], b.Entries[2]}
	}), ks)
	if err != nil {
		t.Fatalf("catalog without service-recover refused: %v", err)
	}
	cfg.Catalog = lacking
	m, err := VerifyManifest(fx.manifestDoc(t, nil), cfg)
	wantRejected(t, m, err, CodeManifestInvalid)
}
