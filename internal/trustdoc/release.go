package trustdoc

import (
	"crypto/ed25519"
	"crypto/sha256"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Software release manifest (signing-and-updates §4.2, §4.7).
const (
	DomainRelease   = "warden/v1/software-release"
	MaxReleaseBytes = 16384
)

// CodeReleaseInvalid is the release document's refusal code (§4.7).
const CodeReleaseInvalid Code = "RELEASE_INVALID"

// VerifiedRelease is a release document that passed VerifyRelease.
type VerifiedRelease struct {
	Body  *wardenv1.ReleaseBody
	KeyID [sha256.Size]byte
	Hash  [sha256.Size]byte
}

// Sequence is the release_sequence; the minimum is the caller's check.
func (r *VerifiedRelease) Sequence() uint64 { return r.Body.GetReleaseSequence() }

// VerifyRelease verifies raw as a release document signed by a release
// key of ks. Every failure is a *Rejection with CodeReleaseInvalid.
func VerifyRelease(raw []byte, ks *Keyset) (*VerifiedRelease, error) {
	_, _ = raw, ks
	return nil, reject(CodeReleaseInvalid, "not implemented")
}

// HasReleaseKey reports whether der is byte-equal to a release key of k.
func (k *Keyset) HasReleaseKey(der []byte) bool {
	_ = der
	return false
}

// CAEntry is one controlplane_cas entry of a verified keyset.
type CAEntry struct {
	Fingerprint [sha256.Size]byte
	NotBefore   int64
	NotAfter    int64
}

// ControlPlaneCAs returns a copy of the keyset's control-plane CA entries.
func (k *Keyset) ControlPlaneCAs() []CAEntry { return nil }

// ParseRootKeyPEM accepts only the canonical root public key file of §4.3
// and returns the key and its fingerprint, SHA-256 of the DER.
func ParseRootKeyPEM(b []byte) (ed25519.PublicKey, [sha256.Size]byte, error) {
	_ = b
	return nil, [sha256.Size]byte{}, reject(CodeKeysetInvalid, "not implemented")
}
