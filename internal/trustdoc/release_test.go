package trustdoc

// Release verifier and keyset accessor tests (issue #108 part 1a;
// signing-and-updates §4.2, §4.3, §4.4, §4.7; agent-packaging R21 steps 1,
// 3, 4 and 6). Written before the implementation: every test here fails
// against the stubs of release.go. Every key is generated at runtime. No
// test here uses t.Parallel: VerifyRelease moves package counters that
// other tests read.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Written out independently of DomainRelease (see helpers_test.go).
const litDomainRelease = "warden/v1/software-release\x00"

const (
	acAgent = wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_AGENT
	acExec  = wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_EXECUTOR
	acAdmin = wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_ADMIN_TOOL
	aaAMD   = wardenv1.ArtifactArch_ARTIFACT_ARCH_AMD64
	aaARM   = wardenv1.ArtifactArch_ARTIFACT_ARCH_ARM64

	maxArtifactSize = 64 << 20 // 67,108,864 (§4.7)
)

func artifact(c wardenv1.ArtifactComponent, a wardenv1.ArtifactArch, fill byte, size uint64) *wardenv1.Artifact {
	return &wardenv1.Artifact{Component: c, Arch: a, Sha256: bytes.Repeat([]byte{fill}, 32), Size: size}
}

// releaseBody is a valid release document sorted by (component, arch).
func releaseBody() *wardenv1.ReleaseBody {
	return &wardenv1.ReleaseBody{
		FormatVersion:   1,
		Product:         "warden-agent",
		Version:         "1.2.3-rc.1",
		ReleaseSequence: 4,
		ReleasedAt:      fakeNow - 10,
		Artifacts: []*wardenv1.Artifact{
			artifact(acAgent, aaAMD, 0x11, 1000),
			artifact(acAgent, aaARM, 0x12, 1001),
			artifact(acExec, aaAMD, 0x13, maxArtifactSize),
			artifact(acAdmin, aaAMD, 0x14, 1),
		},
	}
}

func (fx *fixture) releaseDoc(tb testing.TB, mut func(*wardenv1.ReleaseBody)) []byte {
	tb.Helper()
	b := releaseBody()
	if mut != nil {
		mut(b)
	}
	return catalogSigned(tb, fx.relKey, litDomainRelease, marshalDet(tb, b))
}

func wantReleaseRejected(tb testing.TB, r *VerifiedRelease, err error) {
	tb.Helper()
	var rej *Rejection
	if !errors.As(err, &rej) || rej.Code != CodeReleaseInvalid {
		tb.Fatalf("err = %v, want *Rejection %s", err, CodeReleaseInvalid)
	}
	if r != nil {
		tb.Fatal("rejected release returned non-nil *VerifiedRelease")
	}
}

// Case 1: a valid release verifies under either release key of the keyset,
// and the result carries the decoded body, the signer and the R7 hash.
func TestVerifyReleaseAccepts(t *testing.T) {
	if DomainRelease != "warden/v1/software-release" || MaxReleaseBytes != 16384 || CodeReleaseInvalid != "RELEASE_INVALID" {
		t.Fatal("release constants differ from signing-and-updates §4.2, §4.7")
	}
	fx := newFixture(t)
	body := marshalDet(t, releaseBody())
	raw := catalogSigned(t, fx.relKey, litDomainRelease, body)
	r, err := VerifyRelease(raw, fx.keyset(t, nil))
	if err != nil {
		t.Fatalf("VerifyRelease(valid) = %v", err)
	}
	if !proto.Equal(r.Body, releaseBody()) || r.Sequence() != 4 {
		t.Error("decoded body or sequence differs from the signed one")
	}
	if !bytes.Equal(r.KeyID[:], p256ID(t, fx.relKey)) {
		t.Error("KeyID is not the release key fingerprint")
	}
	if r.Hash != sha256.Sum256(message(litDomainRelease, body)) {
		t.Error("Hash is not SHA-256(domain || 0x00 || body)")
	}
	k2 := newP256(t)
	raw2 := catalogSigned(t, k2, litDomainRelease, body)
	if _, err := VerifyRelease(raw2, fx.keyset(t, withSecondRelease(t, k2))); err != nil {
		t.Errorf("release signed by the keyset's second release key refused: %v", err)
	}
}

// Case 2: signature and signer attacks. Each variant is refused with
// RELEASE_INVALID and no result.
func TestVerifyReleaseRefusesSignature(t *testing.T) {
	fx := newFixture(t)
	ks := fx.keyset(t, nil)
	body := marshalDet(t, releaseBody())
	other := newP256(t)
	good := catalogSigned(t, fx.relKey, litDomainRelease, body)
	if _, err := VerifyRelease(good, ks); err != nil {
		t.Fatalf("control: the unmodified release is refused: %v", err)
	}
	tampered := bytes.Clone(body)
	tampered[len(tampered)/2] ^= 0x01
	variants := map[string]struct {
		raw []byte
		ks  *Keyset
	}{
		"signed by a key not in the keyset": {catalogSigned(t, other, litDomainRelease, body), ks},
		"foreign signer claims the release key_id": {
			wrap(p256ID(t, fx.relKey), body, signP256(t, other, litDomainRelease, body)), ks},
		"signature over the catalog domain":    {catalogSigned(t, fx.relKey, litDomainCatalog, body), ks},
		"a valid catalog offered as a release": {fx.catalogDoc(t, nil), ks},
		"one body byte flipped after signing": {
			wrap(p256ID(t, fx.relKey), tampered, signP256(t, fx.relKey, litDomainRelease, body)), ks},
		"one signature byte flipped": {flipLast(good), ks},
		"Ed25519 signature by the root key": {
			wrap(spkiID(t, fx.root.pub), body, sign(fx.root, litDomainRelease, body)), ks},
		"nil keyset (trust state unavailable)": {good, nil},
		"empty input":                          {nil, ks},
	}
	for name, v := range variants {
		t.Run(name, func(t *testing.T) {
			r, err := VerifyRelease(v.raw, v.ks)
			wantReleaseRejected(t, r, err)
		})
	}
}

// Case 3: the size limit (before any signature check) and the field
// limits of §4.7. Every body here is correctly signed by the release key.
func TestVerifyReleaseRefusesBody(t *testing.T) {
	fx := newFixture(t)
	ks := fx.keyset(t, nil)
	if _, err := VerifyRelease(fx.releaseDoc(t, nil), ks); err != nil {
		t.Fatalf("control: the unmodified release is refused: %v", err)
	}

	t.Run("MaxReleaseBytes+1, refused before verification", func(t *testing.T) {
		body := fBytes(marshalDet(t, releaseBody()), 100, make([]byte, MaxReleaseBytes))
		raw := catalogSigned(t, fx.relKey, litDomainRelease, body)
		before := signatureVerifies.Load()
		r, err := VerifyRelease(raw, ks)
		wantReleaseRejected(t, r, err)
		if signatureVerifies.Load() != before {
			t.Error("oversized release reached signature verification")
		}
	})

	muts := map[string]func(*wardenv1.ReleaseBody){
		"format_version 2":           func(b *wardenv1.ReleaseBody) { b.FormatVersion = 2 },
		"product warden-agen":        func(b *wardenv1.ReleaseBody) { b.Product = "warden-agen" },
		"product with trailing NUL":  func(b *wardenv1.ReleaseBody) { b.Product = "warden-agent\x00" },
		"version with build meta":    func(b *wardenv1.ReleaseBody) { b.Version = "1.2.3+build.1" },
		"version 33 characters":      func(b *wardenv1.ReleaseBody) { b.Version = "1.2.3-" + strings.Repeat("a", 27) },
		"release_sequence 0":         func(b *wardenv1.ReleaseBody) { b.ReleaseSequence = 0 },
		"release_sequence 2^63":      func(b *wardenv1.ReleaseBody) { b.ReleaseSequence = math.MaxInt64 + 1 },
		"released_at 0":              func(b *wardenv1.ReleaseBody) { b.ReleasedAt = 0 },
		"released_at 2^40":           func(b *wardenv1.ReleaseBody) { b.ReleasedAt = 1 << 40 },
		"no artifacts":               func(b *wardenv1.ReleaseBody) { b.Artifacts = nil },
		"artifacts out of order":     func(b *wardenv1.ReleaseBody) { b.Artifacts[0], b.Artifacts[2] = b.Artifacts[2], b.Artifacts[0] },
		"arch out of order":          func(b *wardenv1.ReleaseBody) { b.Artifacts[0], b.Artifacts[1] = b.Artifacts[1], b.Artifacts[0] },
		"duplicate (component,arch)": func(b *wardenv1.ReleaseBody) { b.Artifacts[1] = artifact(acAgent, aaAMD, 0x15, 5) },
		"component UNSPECIFIED":      func(b *wardenv1.ReleaseBody) { b.Artifacts[0].Component = 0 },
		"component 5":                func(b *wardenv1.ReleaseBody) { b.Artifacts[3].Component = 5 },
		"arch UNSPECIFIED":           func(b *wardenv1.ReleaseBody) { b.Artifacts[0].Arch = 0 },
		"sha256 31 bytes":            func(b *wardenv1.ReleaseBody) { b.Artifacts[0].Sha256 = b.Artifacts[0].Sha256[:31] },
		"size 0":                     func(b *wardenv1.ReleaseBody) { b.Artifacts[0].Size = 0 },
		"size 64 MiB + 1":            func(b *wardenv1.ReleaseBody) { b.Artifacts[2].Size = maxArtifactSize + 1 },
		"17 artifacts": func(b *wardenv1.ReleaseBody) {
			for len(b.Artifacts) < 17 {
				b.Artifacts = append(b.Artifacts, artifact(acAdmin, aaARM, 0x16, 1))
			}
		},
	}
	for name, mut := range muts {
		t.Run(name, func(t *testing.T) {
			r, err := VerifyRelease(fx.releaseDoc(t, mut), ks)
			wantReleaseRejected(t, r, err)
		})
	}
	t.Run("unknown body field", func(t *testing.T) {
		raw := catalogSigned(t, fx.relKey, litDomainRelease, fVarint(marshalDet(t, releaseBody()), 99, 1))
		r, err := VerifyRelease(raw, ks)
		wantReleaseRejected(t, r, err)
	})
}

// Case 4: R21 steps 3 and 4 read the keyset through these accessors.
// HasReleaseKey is byte equality with a release key (Nofal's condition:
// release-key.der is never trusted on its own); ControlPlaneCAs is a copy.
func TestKeysetReleaseKeyAndCAs(t *testing.T) {
	fx := newFixture(t)
	k2 := newP256(t)
	ks := fx.keyset(t, withSecondRelease(t, k2))
	if !ks.HasReleaseKey(fx.rel) || !ks.HasReleaseKey(p256DER(t, k2)) {
		t.Error("HasReleaseKey is false for a release key of the keyset")
	}
	for name, der := range map[string][]byte{
		"other P-256 key":     p256DER(t, newP256(t)),
		"truncated (90)":      fx.rel[:90],
		"trailing byte (92)":  append(bytes.Clone(fx.rel), 0),
		"fingerprint not DER": p256ID(t, fx.relKey),
		"empty":               nil,
	} {
		if ks.HasReleaseKey(der) {
			t.Errorf("HasReleaseKey(%s) = true", name)
		}
	}

	ca2 := bytes.Repeat([]byte{0xff}, 32)
	ks = fx.keyset(t, func(b *wardenv1.KeysetBody) {
		b.ControlplaneCas = append(b.ControlplaneCas, &wardenv1.CaEntry{Fingerprint: ca2, NotBefore: validFrom + 1, NotAfter: validUntil + 1})
		sortKeyset(b)
	})
	cas := ks.ControlPlaneCAs()
	if len(cas) != 2 {
		t.Fatalf("ControlPlaneCAs() has %d entries, want 2", len(cas))
	}
	want := map[[32]byte][2]int64{[32]byte(fx.ca): {validFrom, validUntil}, [32]byte(ca2): {validFrom + 1, validUntil + 1}}
	for _, c := range cas {
		if v, ok := want[c.Fingerprint]; !ok || v != [2]int64{c.NotBefore, c.NotAfter} {
			t.Errorf("unexpected CA entry %x %d %d", c.Fingerprint, c.NotBefore, c.NotAfter)
		}
	}
	cas[0].NotAfter, cas[0].Fingerprint[0] = math.MaxInt64, cas[0].Fingerprint[0]^0xff
	again := ks.ControlPlaneCAs()
	if again[0].NotAfter == math.MaxInt64 || again[0].Fingerprint == cas[0].Fingerprint {
		t.Error("ControlPlaneCAs returns the keyset's own storage, not a copy")
	}
}

// Case 5: the root public key file of §4.3. Only the canonical PEM of an
// Ed25519 key is accepted; its fingerprint is SHA-256 of the DER.
func TestParseRootKeyPEM(t *testing.T) {
	fx := newFixture(t)
	der, err := x509.MarshalPKIXPublicKey(fx.root.pub)
	if err != nil {
		t.Fatal(err)
	}
	good := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pub, fp, err := ParseRootKeyPEM(good)
	if err != nil {
		t.Fatalf("ParseRootKeyPEM(canonical) = %v", err)
	}
	if !bytes.Equal(pub, fx.root.pub) || fp != sha256.Sum256(der) {
		t.Error("key or fingerprint differs from the input")
	}

	p256, err := x509.MarshalPKIXPublicKey(&newP256(t).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	other := newKey(t)
	otherDER, err := x509.MarshalPKIXPublicKey(other.pub)
	if err != nil {
		t.Fatal(err)
	}
	crlf := bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n"))
	for name, b := range map[string][]byte{
		"CRLF line endings":      crlf,
		"two final newlines":     append(bytes.Clone(good), '\n'),
		"data before the block":  append([]byte("x\n"), good...),
		"data after the block":   append(bytes.Clone(good), 'x'),
		"PEM header":             pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"Comment": "x"}, Bytes: der}),
		"type CERTIFICATE":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"P-256 key":              pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: p256}),
		"raw 32-byte key":        pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: fx.root.pub}),
		"DER with trailing byte": pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: append(bytes.Clone(der), 0)}),
		"two blocks":             append(bytes.Clone(good), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: otherDER})...),
		"bare DER":               der,
		"empty":                  nil,
	} {
		pub, fp, err := ParseRootKeyPEM(b)
		if err == nil || pub != nil || fp != ([32]byte{}) {
			t.Errorf("ParseRootKeyPEM(%s) accepted or returned values with an error", name)
		}
	}
}

// FuzzVerifyRelease: never panics; a refusal is RELEASE_INVALID with no
// result; an acceptance satisfies every §4.7 invariant. The valid seed
// must be accepted, so a verifier that refuses everything fails too.
func FuzzVerifyRelease(f *testing.F) {
	fx := newFixture(f)
	ks := fx.keyset(f, nil)
	body := marshalDet(f, releaseBody())
	valid := catalogSigned(f, fx.relKey, litDomainRelease, body)
	f.Add(valid)
	f.Add(catalogSigned(f, fx.relKey, litDomainCatalog, body))
	f.Add(catalogSigned(f, newP256(f), litDomainRelease, body))
	f.Add(flipLast(valid))
	f.Add(fx.releaseDoc(f, func(b *wardenv1.ReleaseBody) { b.Artifacts[0], b.Artifacts[1] = b.Artifacts[1], b.Artifacts[0] }))
	f.Add(catalogSigned(f, fx.relKey, litDomainRelease, fBytes(body, 100, make([]byte, MaxReleaseBytes))))
	f.Add([]byte{})

	relID := p256ID(f, fx.relKey)
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := VerifyRelease(raw, ks)
		if bytes.Equal(raw, valid) && err != nil {
			t.Fatalf("valid seed refused: %v", err)
		}
		if err != nil {
			wantReleaseRejected(t, r, err)
			return
		}
		if len(raw) > MaxReleaseBytes {
			t.Fatalf("accepted %d bytes > MaxReleaseBytes", len(raw))
		}
		var doc wardenv1.SignedDocument
		if err := proto.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("accepted bytes that are not a SignedDocument: %v", err)
		}
		if r.Hash != sha256.Sum256(message(litDomainRelease, doc.GetBody())) || !bytes.Equal(r.KeyID[:], relID) {
			t.Fatal("Hash or KeyID inconsistent with the accepted document")
		}
		b := r.Body
		if b.GetFormatVersion() != 1 || b.GetProduct() != "warden-agent" || r.Sequence() < 1 || r.Sequence() > math.MaxInt64 {
			t.Fatal("accepted header out of §4.7 limits")
		}
		arts := b.GetArtifacts()
		if len(arts) < 1 || len(arts) > 16 {
			t.Fatalf("accepted %d artifacts", len(arts))
		}
		for i, a := range arts {
			if a.GetComponent() < 1 || a.GetComponent() > 4 || a.GetArch() < 1 || a.GetArch() > 2 ||
				len(a.GetSha256()) != 32 || a.GetSize() < 1 || a.GetSize() > maxArtifactSize {
				t.Fatalf("accepted artifact %d out of limits", i)
			}
			if i > 0 {
				p, c := arts[i-1], a
				if p.GetComponent() > c.GetComponent() || (p.GetComponent() == c.GetComponent() && p.GetArch() >= c.GetArch()) {
					t.Fatal("accepted artifacts not strictly sorted by (component, arch)")
				}
			}
		}
	})
}

// FuzzParseRootKeyPEM (CLAUDE.md: a fuzz test for every touched
// validator): never panics, and whatever it accepts is the canonical
// encoding of an Ed25519 key whose fingerprint it returns.
func FuzzParseRootKeyPEM(f *testing.F) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		f.Fatal(err)
	}
	valid := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	f.Add(valid)
	f.Add(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"X": "y"}, Bytes: der}))
	f.Add(bytes.TrimSuffix(valid, []byte("\n")))
	f.Add(append(bytes.Clone(valid), valid...))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		key, fp, err := ParseRootKeyPEM(b)
		if err != nil {
			if key != nil {
				t.Fatal("key returned with an error")
			}
			return
		}
		d, err := x509.MarshalPKIXPublicKey(key)
		if err != nil || !bytes.Equal(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: d}), b) {
			t.Fatal("accepted a non-canonical root key file")
		}
		if fp != sha256.Sum256(d) {
			t.Fatal("fingerprint is not SHA-256 of the DER")
		}
	})
}
