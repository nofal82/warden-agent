package controlplane_test

import (
	"crypto/x509"
	"testing"
	"time"
)

// Issue #103: the fake stream server verifies the agent's client chain
// with crypto/tls against the real clock, not testNow. Those fixtures
// must hold at testNow and at any later real time, so they can never
// expire again (they did on 2026-12-05).
func TestStreamClientChainCannotExpire(t *testing.T) {
	t.Parallel()
	p := newStreamPKI(t)
	leaf, err := x509.ParseCertificate(p.client.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*x509.Certificate{"agent CA": p.agentCA.cert, "agent leaf": leaf} {
		if !c.NotAfter.Equal(neverExpires) {
			t.Errorf("%s: NotAfter %v, want %v (checked by the real clock)", name, c.NotAfter, neverExpires)
		}
		if c.NotBefore.After(testNow) || c.NotBefore.After(time.Now()) {
			t.Errorf("%s: NotBefore %v after testNow or now", name, c.NotBefore)
		}
	}
}
