//go:build wardentest

package executor

// Attack tests for readRootKey (issue #114; signing-and-updates §4.3 "Root
// public key file"). Every key is generated at runtime; PEM framing is
// produced by encoding/pem or built from fragments, never written out.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nofal82/warden-agent/internal/executor/resultkey"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
	"github.com/nofal82/warden-agent/internal/trustdoc"
)

// rootKeyTree makes a 0700 top and etc directory for the root key file.
func rootKeyTree(tb testing.TB) (rootfile.Policy, string) {
	tb.Helper()
	top := tb.TempDir()
	etc := filepath.Join(top, "etc")
	if err := chmodDir(top, 0o700); err != nil {
		tb.Fatal(err)
	}
	if err := os.Mkdir(etc, 0o700); err != nil {
		tb.Fatal(err)
	}
	return rootfile.ForTest(ownUID(), top), filepath.Join(etc, "root-key.pub")
}

func putRootKey(tb testing.TB, path string, b []byte) {
	tb.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		tb.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		tb.Fatal(err)
	}
}

func pemOf(typ string, der []byte, h map[string]string) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der, Headers: h})
}

func TestReadRootKey(t *testing.T) {
	hardened(t)
	k := newEd(t)
	der := spkiDER(t, k.pub)
	good := pemOf("PUBLIC KEY", der, nil)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Long-form length on the outer SEQUENCE: same content, non-canonical DER.
	longForm := append([]byte{0x30, 0x81, der[1]}, der[2:]...)
	rsaType := "RSA " + "PUBLIC KEY"

	p, path := rootKeyTree(t)
	putRootKey(t, path, good)
	pub, fp, err := readRootKey(p, path)
	want := sha256.Sum256(der)
	if err != nil || !bytes.Equal(pub, k.pub) || !bytes.Equal(fp, want[:]) {
		t.Fatalf("valid control: err %v, key match %v, fp match %v", err, bytes.Equal(pub, k.pub), bytes.Equal(fp, want[:]))
	}

	refused := []struct {
		name string
		file []byte
	}{
		{"one header", pemOf("PUBLIC KEY", der, map[string]string{"Comment": "FAKE-123"})},
		{"two headers", pemOf("PUBLIC KEY", der, map[string]string{"A-Note": "x", "Comment": "y"})},
		{"proc-type dek-info", pemOf("PUBLIC KEY", der, map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899AABBCCDDEEFF"})},
		{"crlf", bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n"))},
		{"no final newline", bytes.TrimSuffix(good, []byte("\n"))},
		{"two final newlines", append(bytes.Clone(good), '\n')},
		{"two blocks", append(bytes.Clone(good), good...)},
		{"leading bytes", append([]byte("x\n"), good...)},
		{"trailing bytes", append(bytes.Clone(good), "x\n"...)},
		{"rsa public key type", pemOf(rsaType, der, nil)},
		{"p-256 key", pemOf("PUBLIC KEY", spkiDER(t, &ec.PublicKey), nil)},
		{"non-canonical der long-form length", pemOf("PUBLIC KEY", longForm, nil)},
		{"blank line before the block", append([]byte("\n"), good...)},
		{"crlf on the final line only", append(bytes.TrimSuffix(good, []byte("\n")), "\r\n"...)},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			p, path := rootKeyTree(t)
			putRootKey(t, path, c.file)
			pub, fp, err := readRootKey(p, path)
			if err == nil || pub != nil || fp != nil {
				t.Fatalf("accepted (err %v, key %v, fp %x); §4.3 requires refusal", err, pub != nil, fp)
			}
			// The parser refuses, not an earlier read check.
			var rej *trustdoc.Rejection
			if !errors.As(err, &rej) {
				t.Fatalf("refused by %v, not by the §4.3 parser", err)
			}
		})
	}
	// An empty file is refused by the file policy (minimum size 1) first.
	p, path = rootKeyTree(t)
	putRootKey(t, path, nil)
	if _, _, err := readRootKey(p, path); err == nil {
		t.Fatal("empty root key file accepted")
	}
}

// FuzzReadRootKey: whatever is accepted is byte-for-byte the canonical
// header-free PEM of the returned key, and the fingerprint is SHA-256 of
// that key's DER.
func FuzzReadRootKey(f *testing.F) {
	if err := resultkey.Harden(); err != nil {
		f.Fatalf("Harden: %v", err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	der := spkiDER(f, pub)
	good := pemOf("PUBLIC KEY", der, nil)
	f.Add(good)
	f.Add(pemOf("PUBLIC KEY", der, map[string]string{"Comment": "FAKE-123"}))
	f.Add(bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")))
	p, path := rootKeyTree(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		putRootKey(t, path, b)
		key, fp, err := readRootKey(p, path)
		if err != nil {
			return
		}
		kder := spkiDER(t, key)
		if canon := pemOf("PUBLIC KEY", kder, nil); !bytes.Equal(canon, b) {
			t.Fatalf("accepted non-canonical file %q", b)
		}
		if sum := sha256.Sum256(kder); !bytes.Equal(fp, sum[:]) {
			t.Fatalf("fingerprint %x is not SHA-256 of the DER", fp)
		}
	})
}
