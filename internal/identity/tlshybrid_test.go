package identity

// Go reviewer round 6, item 26 (decision 0014, "Post-quantum"): the
// agent's TLS client offers the hybrid group X25519MLKEM768, and only it,
// so an endpoint that allows only classical groups is refused: no
// classical-only fallback. TLS 1.3 binds the key-share choice into the
// transcript, so the pin is about refusing classical-only endpoints, not
// about an active downgrade (an attacker cannot strip the hybrid group
// unnoticed).

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClientTLSConfigHybridGroupOnly(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "cp CA", time.Now())
	cfg := mustClientTLS(t, []*x509.Certificate{ca.cert}, testServerName, nil, nil)
	if !slices.Equal(cfg.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) {
		t.Fatalf("CurvePreferences = %v, want only X25519MLKEM768", cfg.CurvePreferences)
	}
}

func TestHandshakeHybridGroup(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ca := newCA(t, "cp CA", now)
	srv := issueServer(t, ca, testServerName, now, nil)
	cases := []struct {
		name    string
		groups  []tls.CurveID // the server's allowed groups; nil is Go's default
		refused bool
	}{
		{"server default (hybrid available)", nil, false},
		{"server hybrid only", []tls.CurveID{tls.X25519MLKEM768}, false},
		{"server X25519 only: refused", []tls.CurveID{tls.X25519}, true},
		{"server classical groups only: refused", []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var offered []tls.CurveID
			scfg := serverTLS(srv.chain, srv.key, 0)
			scfg.CurvePreferences = tc.groups
			scfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				mu.Lock()
				offered = slices.Clone(h.SupportedCurves)
				mu.Unlock()
				return nil, nil
			}
			cfg := mustClientTLS(t, []*x509.Certificate{ca.cert}, testServerName, nil, nil)
			state, cerr, serr := tlsPair(t, cfg, scfg)
			mu.Lock()
			got := offered
			mu.Unlock()
			if !slices.Equal(got, []tls.CurveID{tls.X25519MLKEM768}) {
				t.Fatalf("client offered %v, want only X25519MLKEM768", got)
			}
			if tc.refused {
				if cerr == nil {
					t.Fatalf("handshake succeeded with %v: a classical-only endpoint must be refused", state.CurveID)
				}
				// Refused for the key exchange, not for anything else.
				if serr == nil || !strings.Contains(serr.Error(), "no key exchanges supported by both client and server") {
					t.Fatalf("server error %v, want the no-shared-group refusal", serr)
				}
				return
			}
			if cerr != nil {
				t.Fatalf("handshake refused: %v", cerr)
			}
			if state.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("negotiated %v, want X25519MLKEM768", state.CurveID)
			}
		})
	}
}

// TestHybridPinSurvivesGODEBUG: the explicit preference list holds even
// with GODEBUG=tlsmlkem=0, which only edits Go's default list (security
// review LOW). Not parallel: it changes the process environment.
func TestHybridPinSurvivesGODEBUG(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	now := time.Now()
	ca := newCA(t, "cp CA", now)
	srv := issueServer(t, ca, testServerName, now, nil)
	scfg := serverTLS(srv.chain, srv.key, 0)
	scfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	cfg := mustClientTLS(t, []*x509.Certificate{ca.cert}, testServerName, nil, nil)
	state, cerr, serr := tlsPair(t, cfg, scfg)
	if cerr != nil || serr != nil {
		t.Fatalf("handshake refused under tlsmlkem=0: client %v, server %v", cerr, serr)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("negotiated %v under tlsmlkem=0, want X25519MLKEM768", state.CurveID)
	}
}
