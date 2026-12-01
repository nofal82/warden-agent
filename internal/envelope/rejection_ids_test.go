//go:build wardentest

package envelope

// Rejection.BodySHA256 is set exactly from check 3 on (the outer parse
// passed; nil for OVERSIZED and MALFORMED), Rejection.ActionID exactly from
// check 6 on (the body passed check 5), and Verified.BodySHA256 is the
// SHA-256 of the signed body bytes (executor-ipc R32, R37, §4.6.1 fields 5
// and 6; issue #77). Error() never carries the action id (R31).

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

func TestRejectionIDs(t *testing.T) {
	validBodyBytes := marshalDet(t, validBody())
	bodyOf := func(mut func(*wardenv1.EnvelopeBody)) []byte { return marshalDet(t, bodyWith(mut)) }
	cases := []struct {
		name     string
		raw      func() ([]byte, []byte) // envelope, and the body field (nil when none parsed)
		code     Code
		check    int
		hasID    bool
		verifier func(t *testing.T) *Verifier
	}{
		{"oversized", func() ([]byte, []byte) { return make([]byte, MaxEnvelopeBytes+1), nil }, CodeOversized, 1, false, nil},
		{"empty", func() ([]byte, []byte) { return nil, nil }, CodeMalformed, 2, false, nil},
		{"garbage", func() ([]byte, []byte) { return []byte("\xff\xff\xff"), nil }, CodeMalformed, 2, false, nil},
		{"63-byte signature", func() ([]byte, []byte) {
			return wrap(keyIDBytes(keyA), validBodyBytes, make([]byte, 63)), nil
		}, CodeMalformed, 2, false, nil},
		{"untrusted key", func() ([]byte, []byte) { return sealBytes(keyOther, validBodyBytes), validBodyBytes }, CodeUnknownKey, 3, false, nil},
		{"bad signature", func() ([]byte, []byte) {
			sig := signBody(keyA, validBodyBytes)
			sig[0] ^= 1
			return wrap(keyIDBytes(keyA), validBodyBytes, sig), validBodyBytes
		}, CodeBadSignature, 4, false, nil},
		{"body invalid", func() ([]byte, []byte) {
			b := bodyOf(func(b *wardenv1.EnvelopeBody) { b.ActionId = strings.ToUpper(validActionID) })
			return sealBytes(keyA, b), b
		}, CodeBodyInvalid, 5, false, nil},
		{"unsupported format version", func() ([]byte, []byte) {
			b := bodyOf(func(b *wardenv1.EnvelopeBody) { b.FormatVersion = 2 })
			return sealBytes(keyA, b), b
		}, CodeUnsupportedFormatVersion, 6, true, nil},
		{"key not valid at created_at", func() ([]byte, []byte) {
			return sealBytes(keyA, validBodyBytes), validBodyBytes
		}, CodeUnknownKey, 7, true, func(t *testing.T) *Verifier {
			return mustVerifier(t, mustKeySet(t, trusted(keyA, fakeNow-5, maxTime)), serverA, fakeNow)
		}},
		{"lifetime invalid", func() ([]byte, []byte) {
			b := bodyOf(func(b *wardenv1.EnvelopeBody) { b.ExpiresAt = b.CreatedAt })
			return sealBytes(keyA, b), b
		}, CodeLifetimeInvalid, 8, true, nil},
		{"not yet valid", func() ([]byte, []byte) {
			b := bodyOf(func(b *wardenv1.EnvelopeBody) { b.CreatedAt, b.ExpiresAt = fakeNow+61, fakeNow+300 })
			return sealBytes(keyA, b), b
		}, CodeNotYetValid, 9, true, nil},
		{"expired", func() ([]byte, []byte) {
			b := bodyOf(func(b *wardenv1.EnvelopeBody) { b.CreatedAt, b.ExpiresAt = fakeNow-400, fakeNow-61 })
			return sealBytes(keyA, b), b
		}, CodeExpired, 10, true, nil},
		{"wrong host", func() ([]byte, []byte) {
			b := bodyOf(func(b *wardenv1.EnvelopeBody) { b.TargetServerId = serverB })
			return sealBytes(keyA, b), b
		}, CodeWrongHost, 11, true, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := defaultVerifier(t)
			if c.verifier != nil {
				v = c.verifier(t)
			}
			raw, body := c.raw()
			res, err := v.Verify(raw)
			rej := asRejection(t, res, err)
			if rej.Code != c.code || rej.Check != c.check {
				t.Fatalf("got %s (check %d), want %s (check %d)", rej.Code, rej.Check, c.code, c.check)
			}
			if body == nil {
				if rej.BodySHA256 != nil {
					t.Fatalf("BodySHA256 set before the outer parse passed: %x", rej.BodySHA256)
				}
			} else if sum := sha256.Sum256(body); !bytes.Equal(rej.BodySHA256, sum[:]) {
				t.Fatalf("BodySHA256 %x, want SHA-256 of the body field %x", rej.BodySHA256, sum)
			}
			if c.hasID {
				if rej.ActionID != validActionID {
					t.Fatalf("ActionID %q, want %q (set from check 6 on)", rej.ActionID, validActionID)
				}
			} else if rej.ActionID != "" {
				t.Fatalf("ActionID %q set before check 5 passed", rej.ActionID)
			}
			if strings.Contains(rej.Error(), validActionID) || strings.Contains(rej.Error(), "0a1b2c3d4e5f") {
				t.Fatalf("Error() carries the action id: %q", rej.Error())
			}
		})
	}

	t.Run("verified body hash", func(t *testing.T) {
		res, err := defaultVerifier(t).Verify(sealBytes(keyA, validBodyBytes))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if sum := sha256.Sum256(validBodyBytes); res.BodySHA256 != sum {
			t.Fatalf("Verified.BodySHA256 %x, want %x", res.BodySHA256, sum)
		}
	})
}
