package trustdoc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"math"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Software release manifest (signing-and-updates §4.2, §4.7).
const (
	DomainRelease   = "warden/v1/software-release"
	MaxReleaseBytes = 16384
)

// CodeReleaseInvalid is the release document's refusal code (§4.7).
const CodeReleaseInvalid Code = "RELEASE_INVALID"

// Limits of §4.7.
const (
	maxArtifacts     = 16
	maxArtifactBytes = 64 << 20
	releaseProduct   = "warden-agent"
)

// VerifiedRelease is a release document that passed VerifyRelease. Body
// is the verifier's own decoded copy; callers treat it as read-only.
type VerifiedRelease struct {
	Body *wardenv1.ReleaseBody
	// KeyID is the fingerprint of the release key that signed it.
	KeyID [sha256.Size]byte
	// Hash is the R7 document hash, SHA-256(DOMAIN || 0x00 || body).
	Hash [sha256.Size]byte
}

// Sequence is the release_sequence. Whether it is high enough is the
// caller's check (R15a minimum), as for the other kinds.
func (r *VerifiedRelease) Sequence() uint64 { return r.Body.GetReleaseSequence() }

// VerifyRelease verifies raw as a software release manifest signed by one
// of the release keys of ks, in the order of every kind: size limit,
// strict outer decode, key from the trusted keyset, signature, then the
// strict body decode and the §4.7 limits. Every failure is a *Rejection
// with CodeReleaseInvalid.
func VerifyRelease(raw []byte, ks *Keyset) (*VerifiedRelease, error) {
	r, reason := verifyRelease(raw, ks)
	if reason != "" {
		return nil, reject(CodeReleaseInvalid, reason)
	}
	return r, nil
}

func verifyRelease(raw []byte, ks *Keyset) (*VerifiedRelease, string) {
	if ks == nil {
		return nil, "trust state unavailable"
	}
	doc, reason := openOuterSig(raw, MaxReleaseBytes, minECDSASig, maxECDSASig, "signature is not 8 to 72 bytes")
	if reason != "" {
		return nil, reason
	}
	key, ok := releaseKeyFor(ks, doc.GetKeyId())
	if !ok {
		return nil, "key_id is not a release key of the installed keyset"
	}
	body := new(wardenv1.ReleaseBody)
	hash, reason := verifyThenDecode(DomainRelease, doc, body, func(msg, sig []byte) bool {
		return verifyP256(key.pub, msg, sig)
	})
	if reason != "" {
		return nil, reason
	}
	if reason := checkReleaseBody(body); reason != "" {
		return nil, reason
	}
	return &VerifiedRelease{Body: body, KeyID: key.id, Hash: hash}, ""
}

func checkReleaseBody(b *wardenv1.ReleaseBody) string {
	switch {
	case b.GetFormatVersion() != 1:
		return "unsupported format_version"
	case b.GetProduct() != releaseProduct:
		return "product is not warden-agent"
	case len(b.GetVersion()) > maxVersionLen || !semverRE.MatchString(b.GetVersion()):
		return "version is not SemVer"
	case b.GetReleaseSequence() < 1 || b.GetReleaseSequence() > math.MaxInt64:
		return "release_sequence out of range"
	case b.GetReleasedAt() < 1 || b.GetReleasedAt() > maxTime:
		return "released_at out of range"
	case len(b.GetArtifacts()) < 1 || len(b.GetArtifacts()) > maxArtifacts:
		return "artifact count out of range"
	}
	return checkArtifacts(b.GetArtifacts())
}

// checkArtifacts: each field in range, sorted by (component, arch) with
// one artifact per pair.
func checkArtifacts(arts []*wardenv1.Artifact) string {
	for i, a := range arts {
		_, okC := wardenv1.ArtifactComponent_name[int32(a.GetComponent())]
		_, okA := wardenv1.ArtifactArch_name[int32(a.GetArch())]
		switch {
		case !okC || a.GetComponent() == wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_UNSPECIFIED:
			return "artifact component invalid"
		case !okA || a.GetArch() == wardenv1.ArtifactArch_ARTIFACT_ARCH_UNSPECIFIED:
			return "artifact arch invalid"
		case len(a.GetSha256()) != sha256.Size:
			return "artifact sha256 is not 32 bytes"
		case a.GetSize() < 1 || a.GetSize() > maxArtifactBytes:
			return "artifact size out of range"
		}
		if i > 0 {
			p := arts[i-1]
			if p.GetComponent() > a.GetComponent() || p.GetComponent() == a.GetComponent() && p.GetArch() >= a.GetArch() {
				return "artifacts not sorted or not one per (component, arch)"
			}
		}
	}
	return ""
}

// HasReleaseKey reports whether der is byte-equal to a release key of k
// (agent-identity R10b item 2: the install bundle's release key file is
// never trusted on its own).
func (k *Keyset) HasReleaseKey(der []byte) bool {
	for _, r := range k.release {
		if bytes.Equal(r.der, der) {
			return true
		}
	}
	return false
}

// CAEntry is one controlplane_cas entry of a verified keyset; bounds are
// Unix seconds, both inclusive.
type CAEntry struct {
	Fingerprint [sha256.Size]byte
	NotBefore   int64
	NotAfter    int64
}

// ControlPlaneCAs returns a copy of the keyset's control-plane CA entries
// (agent-identity R10b item 1).
func (k *Keyset) ControlPlaneCAs() []CAEntry { return append([]CAEntry(nil), k.cas...) }

// ParseRootKeyPEM accepts only the canonical root public key file of §4.3:
// one PUBLIC KEY block, no headers, nothing before it and nothing after
// it but one final newline, an Ed25519 DER that re-marshals to the same
// bytes. It returns the key and its fingerprint, SHA-256 of the DER.
func ParseRootKeyPEM(b []byte) (ed25519.PublicKey, [sha256.Size]byte, error) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" || len(blk.Headers) != 0 || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(blk), b) {
		return nil, [sha256.Size]byte{}, reject(CodeKeysetInvalid, "root key is not one canonical PUBLIC KEY block")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	key, ok := pub.(ed25519.PublicKey)
	if err != nil || !ok {
		return nil, [sha256.Size]byte{}, reject(CodeKeysetInvalid, "root key is not an Ed25519 public key")
	}
	if der, err := x509.MarshalPKIXPublicKey(key); err != nil || !bytes.Equal(der, blk.Bytes) {
		return nil, [sha256.Size]byte{}, reject(CodeKeysetInvalid, "root key DER is not canonical")
	}
	return key, sha256.Sum256(blk.Bytes), nil
}
