package advisory_test

// Attack tests for the manifest "none accepted" hint (issue #109):
// signing-and-updates R33 and AC11, agent-packaging R22, agent-identity
// §5.1 step 3. The agent hands the bundle manifest to the executor only
// while STATUS reports the manifest as NONE_ACCEPTED; any other state, and
// any decode failure, must read as "do not hand it". Written before the
// implementation.

import (
	"bytes"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/agent/advisory"
)

func installedDoc(kind wardenv1.TrustKind, state wardenv1.SequenceState) *wardenv1.InstalledDocument {
	d := &wardenv1.InstalledDocument{Kind: kind, SequenceState: state}
	if state == wardenv1.SequenceState_SEQUENCE_STATE_RECORDED {
		d.Sequence = 7
		d.HashState = wardenv1.HashState_HASH_STATE_KNOWN
		d.Hash = bytes.Repeat([]byte{0x3c}, 32)
		d.InstalledMatches = true
	} else {
		d.HashState = wardenv1.HashState_HASH_STATE_UNKNOWN
	}
	return d
}

// withManifest returns a status body whose installed list holds a recorded
// keyset and catalog and a manifest in state (no manifest when state is
// UNSPECIFIED).
func withManifest(state wardenv1.SequenceState) func(*wardenv1.ExecutorStatusBody) {
	return func(s *wardenv1.ExecutorStatusBody) {
		s.Installed = []*wardenv1.InstalledDocument{
			installedDoc(wardenv1.TrustKind_TRUST_KIND_KEYSET, wardenv1.SequenceState_SEQUENCE_STATE_RECORDED),
			installedDoc(wardenv1.TrustKind_TRUST_KIND_CATALOG, wardenv1.SequenceState_SEQUENCE_STATE_RECORDED),
		}
		if state != wardenv1.SequenceState_SEQUENCE_STATE_UNSPECIFIED {
			s.Installed = append(s.Installed, installedDoc(wardenv1.TrustKind_TRUST_KIND_MANIFEST, state))
		}
	}
}

// TestDecodeStatusManifestNoneAccepted: R33. True only for a decodable
// body with a MANIFEST entry in NONE_ACCEPTED.
func TestDecodeStatusManifestNoneAccepted(t *testing.T) {
	t.Parallel()
	none := wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED
	cases := []struct {
		name   string
		b      []byte
		wantOK bool
		want   bool
	}{
		{"manifest NONE_ACCEPTED", marshal(t, statusBody(withManifest(none))), true, true},
		{"manifest RECORDED", marshal(t, statusBody(withManifest(wardenv1.SequenceState_SEQUENCE_STATE_RECORDED))), true, false},
		{"no MANIFEST entry", marshal(t, statusBody(withManifest(wardenv1.SequenceState_SEQUENCE_STATE_UNSPECIFIED))), true, false},
		{"empty installed", marshal(t, statusBody(func(s *wardenv1.ExecutorStatusBody) { s.Installed = nil })), true, false},
		{"NONE_ACCEPTED but body refused (boot_id absent)", marshal(t, statusBody(func(s *wardenv1.ExecutorStatusBody) {
			withManifest(none)(s)
			s.BootId = nil
		})), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h, ok := advisory.DecodeStatus(tc.b)
			if ok != tc.wantOK {
				t.Fatalf("DecodeStatus ok = %v, want %v", ok, tc.wantOK)
			}
			if h.ManifestNoneAccepted != tc.want {
				t.Fatalf("ManifestNoneAccepted = %v, want %v", h.ManifestNoneAccepted, tc.want)
			}
		})
	}
}
