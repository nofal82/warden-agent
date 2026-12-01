package trustdoc

// Rejection.DocumentSequence (issue #76; executor-ipc R34): set when the
// signature verified and the body decoded but a later check failed, so the
// executor can sign the document's sequence; nil when the signature or
// decode failed, so nothing unauthenticated is ever reported as signed.

import (
	"errors"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

func TestRejectionDocumentSequence(t *testing.T) {
	fx := newFixture(t)
	cfg := cfgFor(fx.keyset(t, nil))

	t.Run("wrong server: set", func(t *testing.T) {
		raw := fx.manifestDoc(t, func(b *wardenv1.ManifestBody) { b.ServerId = serverB; b.Sequence = 42 })
		_, err := VerifyManifest(raw, cfg)
		var r *Rejection
		if !errors.As(err, &r) || r.Code != CodeManifestInvalid {
			t.Fatalf("err %v, want MANIFEST_INVALID", err)
		}
		if r.DocumentSequence == nil || *r.DocumentSequence != 42 {
			t.Fatalf("DocumentSequence %v, want 42", r.DocumentSequence)
		}
	})
	t.Run("bad signature: nil", func(t *testing.T) {
		raw := fx.manifestDoc(t, func(b *wardenv1.ManifestBody) { b.Sequence = 42 })
		raw[len(raw)-1] ^= 0x01 // last byte of the signature
		_, err := VerifyManifest(raw, cfg)
		var r *Rejection
		if !errors.As(err, &r) || r.Code != CodeManifestInvalid {
			t.Fatalf("err %v, want MANIFEST_INVALID", err)
		}
		if r.DocumentSequence != nil {
			t.Fatalf("DocumentSequence %d reported for an unverified document", *r.DocumentSequence)
		}
	})
}
