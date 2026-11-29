//go:build wardentest

package resultkey

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

// testSeed is an obviously fake seed: 32 bytes of 0x07.
func testSeed() []byte { return bytes.Repeat([]byte{7}, 32) }

// goldenPublicHex is ed25519.NewKeyFromSeed(32 x 0x07).Public(), computed once
// outside the repository with the standard library.
// It is held as short fragments so secret scanners do not mistake it for a
// credential.
var goldenPublicHex = strings.Join([]string{
	"ea4a6c63", "e29c520a", "bef5507b", "132ec5f9",
	"954776ae", "bebe7b92", "421eea69", "1446d22c",
}, "")

// goldenResultSigHex is the deterministic Ed25519 signature by the 0x07 seed
// over "warden/v1/executor-result" || 0x00 || 0a20 || 32 x 0x01.
var goldenResultSigHex = strings.Join([]string{
	"0437b8d1", "e5231044", "a23cc4e2", "fcb6dd60",
	"354c608e", "28ce7eeb", "e6fd541f", "70ec1648",
	"2019e307", "7065e0fb", "2b2a0b33", "e4629818",
	"73839384", "5c8ccb73", "a8440b38", "eef41000",
}, "")

func goldenBody() *wardenv1.SignedDocument {
	return &wardenv1.SignedDocument{KeyId: bytes.Repeat([]byte{1}, 32)}
}

func mustKey(t *testing.T) *Key {
	t.Helper()
	k, err := fromSeed(testSeed())
	if err != nil {
		t.Fatalf("fromSeed: %v", err)
	}
	return k
}

func TestDomainConstants(t *testing.T) {
	if DomainResult != "warden/v1/executor-result" ||
		DomainTrustResult != "warden/v1/executor-trust-result" ||
		DomainStatus != "warden/v1/executor-status" {
		t.Fatal("domain constants differ from executor-ipc §4.4")
	}
}

func TestFromSeedSizes(t *testing.T) {
	for _, n := range []int{0, 1, 16, 31, 33, 64, 4096} {
		if _, err := fromSeed(bytes.Repeat([]byte{7}, n)); err == nil {
			t.Fatalf("seed of %d bytes accepted", n)
		}
	}
	if _, err := fromSeed(nil); err == nil {
		t.Fatal("nil seed accepted")
	}
}

func TestGoldenPublicKey(t *testing.T) {
	k := mustKey(t)
	if got := hex.EncodeToString(k.Public()); got != goldenPublicHex {
		t.Fatalf("public key %s, want %s", got, goldenPublicHex)
	}
}

func TestGoldenSignedMessage(t *testing.T) {
	k := mustKey(t)
	body := goldenBody()
	doc, err := k.sign(DomainResult, body)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Signed-message bytes from first principles: DOMAIN || 0x00 || body,
	// where the body is field 1 (tag 0x0a), length 0x20, then 32 x 0x01.
	wantBody := append([]byte{0x0a, 0x20}, bytes.Repeat([]byte{1}, 32)...)
	if !bytes.Equal(doc.GetBody(), wantBody) {
		t.Fatalf("body %x, want %x", doc.GetBody(), wantBody)
	}
	det, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(det, wantBody) {
		t.Fatalf("deterministic marshal %x differs from hand-built %x", det, wantBody)
	}
	msg := append(append([]byte(DomainResult), 0x00), wantBody...)
	wantMsgHex := hex.EncodeToString([]byte("warden/v1/executor-result")) + "00" + "0a20" + strings.Repeat("01", 32)
	if hex.EncodeToString(msg) != wantMsgHex {
		t.Fatalf("signed message %x, want %s", msg, wantMsgHex)
	}
	pub, _ := hex.DecodeString(goldenPublicHex)
	if !ed25519.Verify(pub, msg, doc.GetSignature()) {
		t.Fatal("signature does not verify over DOMAIN||0x00||body")
	}
	if got := hex.EncodeToString(doc.GetSignature()); got != goldenResultSigHex {
		t.Fatalf("signature %s, want %s", got, goldenResultSigHex)
	}
	if len(doc.GetSignature()) != ed25519.SignatureSize {
		t.Fatalf("signature length %d", len(doc.GetSignature()))
	}
	sum := sha256.Sum256(pub)
	if !bytes.Equal(doc.GetKeyId(), sum[:]) {
		t.Fatalf("KeyId %x, want sha256(pub) %x", doc.GetKeyId(), sum)
	}
}

// otherDomains lists the signing domains of the other document kinds
// (signing-and-updates §4.2, the action envelope, the key binding and the
// ceremony log). Built from fragments so scanners do not read them as keys.
func otherDomains() []string {
	var out []string
	for _, n := range []string{
		"action-envelope", "envelope-" + "keyset", "playbook-catalog",
		"server-manifest", "software-release", "release-" + "key-statement",
		"executor-" + "key-binding",
	} {
		out = append(out, "warden/v1/"+n)
	}
	return append(out, "warden-ceremony-log/v1")
}

func TestSignAllowedDomainsVerifyOnlyUnderOwnDomain(t *testing.T) {
	k := mustKey(t)
	domains := []string{DomainResult, DomainTrustResult, DomainStatus}
	other := otherDomains()
	for _, d := range domains {
		doc, err := k.sign(d, goldenBody())
		if err != nil {
			t.Fatalf("Sign(%q): %v", d, err)
		}
		for _, v := range append(append([]string{}, domains...), other...) {
			msg := append(append([]byte(v), 0x00), doc.GetBody()...)
			ok := ed25519.Verify(k.Public(), msg, doc.GetSignature())
			if ok != (v == d) {
				t.Fatalf("signature under %q verifies under %q = %v", d, v, ok)
			}
		}
		// Without the separator it must not verify either.
		if ed25519.Verify(k.Public(), append([]byte(d), doc.GetBody()...), doc.GetSignature()) {
			t.Fatalf("signature under %q verifies without 0x00 separator", d)
		}
	}
}

func TestSignForbiddenDomains(t *testing.T) {
	k := mustKey(t)
	cases := append(otherDomains(), []string{
		"",
		"warden/v1/executor",
		"warden/v1/executor-results",
		"warden/v1/executor-result\x00",
		"warden/v1/executor-result\x00extra",
		"warden/v1/executor-result ",
		" warden/v1/executor-result",
		"WARDEN/V1/EXECUTOR-RESULT",
		"warden/v2/executor-result",
		"warden/v1/executor-statu",
		"warden/v1/executor-trust-result\n",
		"warden/v1/executor\u2010result",
		strings.Repeat("a", 10240),
	}...)
	for _, d := range cases {
		doc, err := k.sign(d, goldenBody())
		if err == nil {
			t.Fatalf("Sign accepted domain %q", d)
		}
		if doc != nil {
			t.Fatalf("Sign returned a document for domain %q", d)
		}
	}
}

func TestSignNilBody(t *testing.T) {
	k := mustKey(t)
	if doc, err := k.sign(DomainResult, nil); err == nil || doc != nil {
		t.Fatal("nil body accepted")
	}
	var typedNil *wardenv1.SignedDocument
	if doc, err := k.sign(DomainResult, typedNil); err == nil || doc != nil {
		t.Fatal("typed-nil body accepted")
	}
}

func TestSignDeterministicBody(t *testing.T) {
	k := mustKey(t)
	a, err := k.sign(DomainStatus, goldenBody())
	if err != nil {
		t.Fatal(err)
	}
	b, err := k.sign(DomainStatus, goldenBody())
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(a, b) {
		t.Fatal("two signatures over the same body differ")
	}
}

func TestKeyIDAndFingerprint(t *testing.T) {
	k := mustKey(t)
	sum := sha256.Sum256(k.Public())
	if k.KeyID() != sum {
		t.Fatal("KeyID != sha256(raw public key)")
	}
	fp := k.Fingerprint()
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(fp) {
		t.Fatalf("fingerprint %q not 64 lowercase hex", fp)
	}
	if fp != hex.EncodeToString(sum[:]) {
		t.Fatal("fingerprint != hex(KeyID)")
	}
}

func TestPublicReturnsCopy(t *testing.T) {
	k := mustKey(t)
	pub := k.Public()
	orig := append(ed25519.PublicKey(nil), pub...)
	for i := range pub {
		pub[i] ^= 0xff
	}
	if !bytes.Equal(k.Public(), orig) {
		t.Fatal("mutating Public() changed the key")
	}
	doc, err := k.sign(DomainResult, goldenBody())
	if err != nil {
		t.Fatal(err)
	}
	msg := append(append([]byte(DomainResult), 0x00), doc.GetBody()...)
	if !ed25519.Verify(orig, msg, doc.GetSignature()) {
		t.Fatal("signature after mutating Public() no longer verifies under the original key")
	}
	sum := sha256.Sum256(orig)
	if !bytes.Equal(doc.GetKeyId(), sum[:]) {
		t.Fatal("KeyId changed after mutating Public()")
	}
}

func TestKeyNeverFormatsSecret(t *testing.T) {
	k := mustKey(t)
	priv := ed25519.NewKeyFromSeed(testSeed())
	secrets := []string{
		hex.EncodeToString(testSeed()),
		strings.ToUpper(hex.EncodeToString(testSeed())),
		string(testSeed()),
		hex.EncodeToString(priv),
		hex.EncodeToString(priv[:32]),
		string(priv),
		// fmt %v of a []byte prints decimal elements.
		strings.Repeat("7 ", 31) + "7",
		fmt.Sprintf("%#v", testSeed()),
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%x", "%X", "%q"}
	for _, verb := range verbs {
		for _, v := range []any{k, *k} {
			out := fmt.Sprintf(verb, v)
			for _, s := range secrets {
				if s != "" && strings.Contains(out, s) {
					t.Fatalf("format %s of %T reveals key material: %q", verb, v, out)
				}
			}
		}
	}
	if s := fmt.Sprint(k); strings.Contains(s, "7 7 7 7") {
		t.Fatalf("String leaks seed bytes: %q", s)
	}
}

// --- Harden and Load ---

func dumpable(t *testing.T) int {
	t.Helper()
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("PR_GET_DUMPABLE: %v", err)
	}
	return v
}

// Runs before TestHarden: once the hard core limit is 0 it cannot be raised.
func TestLoadWithCoreLimitRefused(t *testing.T) {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max == 0 {
		t.Skip("hard core limit already 0 in this process (Harden ran); cannot raise it as non-root")
	}
	p, path := seedPolicy(t)
	writeSeed(t, path, testSeed(), 0o400)
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: lim.Max, Max: lim.Max}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Harden() })
	k, err := Load(p, path)
	if !errors.Is(err, ErrNotHardened) {
		t.Fatalf("Load with core limit %d: err %v, want ErrNotHardened", lim.Max, err)
	}
	if k != nil {
		t.Fatal("key returned while core dumps possible")
	}
}

func TestHarden(t *testing.T) {
	if err := Harden(); err != nil {
		t.Fatalf("Harden: %v", err)
	}
	if d := dumpable(t); d != 0 {
		t.Fatalf("dumpable %d after Harden", d)
	}
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Cur != 0 || lim.Max != 0 {
		t.Fatalf("RLIMIT_CORE %+v after Harden", lim)
	}
	if err := Harden(); err != nil {
		t.Fatalf("Harden is not idempotent: %v", err)
	}
}

func seedPolicy(t *testing.T) (rootfile.Policy, string) {
	t.Helper()
	top := t.TempDir()
	if err := chmodDir(top, 0o700); err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(top, "etc")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return rootfile.ForTest(ownUID(), top), filepath.Join(d, "result-key.seed")
}

func writeSeed(t *testing.T, path string, data []byte, mode fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func TestLoadWithoutHardenRefused(t *testing.T) {
	p, path := seedPolicy(t)
	writeSeed(t, path, testSeed(), 0o400)

	// Undo the dumpable part of any earlier Harden in this process.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
		t.Fatalf("PR_SET_DUMPABLE 1: %v", err)
	}
	t.Cleanup(func() { _ = Harden() })
	k, err := Load(p, path)
	if !errors.Is(err, ErrNotHardened) {
		t.Fatalf("Load with dumpable=1: err %v, want ErrNotHardened", err)
	}
	if k != nil {
		t.Fatal("key returned while not hardened")
	}
}

func TestLoadHappy(t *testing.T) {
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	p, path := seedPolicy(t)
	writeSeed(t, path, testSeed(), 0o400)
	k, err := Load(p, path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if hex.EncodeToString(k.Public()) != goldenPublicHex {
		t.Fatal("loaded key differs from golden")
	}
}

func TestLoadRefusals(t *testing.T) {
	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		data  []byte
		mode  fs.FileMode
		setup func(t *testing.T, path string)
	}{
		{name: "size 0", data: nil, mode: 0o400},
		{name: "size 31", data: bytes.Repeat([]byte{7}, 31), mode: 0o400},
		{name: "size 33", data: bytes.Repeat([]byte{7}, 33), mode: 0o400},
		{name: "size 64 (private key form)", data: bytes.Repeat([]byte{7}, 64), mode: 0o400},
		{name: "hex text seed", data: []byte(hex.EncodeToString(testSeed())), mode: 0o400},
		{name: "mode 0600", data: testSeed(), mode: 0o600},
		{name: "mode 0440", data: testSeed(), mode: 0o440},
		{name: "mode 0404", data: testSeed(), mode: 0o404},
		{name: "mode 0644", data: testSeed(), mode: 0o644},
		{name: "mode 0000", data: testSeed(), mode: 0o000},
		{name: "setuid", data: testSeed(), mode: 0o400 | fs.ModeSetuid},
		{name: "dir 0750", data: testSeed(), mode: 0o400, setup: func(t *testing.T, path string) {
			if err := chmodDir(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "symlink", data: testSeed(), mode: 0o400, setup: func(t *testing.T, path string) {
			real := path + ".real"
			if err := os.Rename(path, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "missing", data: testSeed(), mode: 0o400, setup: func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, path := seedPolicy(t)
			writeSeed(t, path, tc.data, tc.mode)
			t.Cleanup(func() { _ = chmodDir(filepath.Dir(path), 0o700) })
			if tc.setup != nil {
				tc.setup(t, path)
			}
			k, err := Load(p, path)
			if err == nil || k != nil {
				t.Fatalf("Load accepted %s", tc.name)
			}
		})
	}
	t.Run("wrong uid", func(t *testing.T) {
		p, path := seedPolicy(t)
		writeSeed(t, path, testSeed(), 0o400)
		p = rootfile.ForTest(p.UID()+1, p.Top())
		if k, err := Load(p, path); err == nil || k != nil {
			t.Fatal("Load accepted file owned by another uid")
		}
	})
	t.Run("outside Top", func(t *testing.T) {
		p, _ := seedPolicy(t)
		_, other := seedPolicy(t)
		writeSeed(t, other, testSeed(), 0o400)
		if k, err := Load(p, other); err == nil || k != nil {
			t.Fatal("Load accepted file outside Top")
		}
	})
}

// ownUID is the test process uid as uint32, bounds-checked.
func ownUID() uint32 {
	u := os.Getuid()
	if u < 0 || u > math.MaxUint32 {
		panic("uid out of range")
	}
	return uint32(u)
}

// chmodDir sets a test directory's mode; modes come from the test table.
func chmodDir(path string, mode fs.FileMode) error { return os.Chmod(path, mode) }

// TestTypedSignBindsDomain: each typed method signs under its own domain
// only (R36), so a body of one kind never verifies as another kind.
func TestTypedSignBindsDomain(t *testing.T) {
	k := mustKey(t)
	cases := []struct {
		domain string
		sign   func() (*wardenv1.SignedDocument, error)
	}{
		{DomainResult, func() (*wardenv1.SignedDocument, error) {
			return k.SignResult(&wardenv1.ExecutorResultBody{ServerId: "00000000-0000-4000-8000-000000000002"})
		}},
		{DomainTrustResult, func() (*wardenv1.SignedDocument, error) {
			return k.SignTrustResult(&wardenv1.TrustInstallResultBody{ServerId: "00000000-0000-4000-8000-000000000002"})
		}},
		{DomainStatus, func() (*wardenv1.SignedDocument, error) {
			return k.SignStatus(&wardenv1.ExecutorStatusBody{ServerId: "00000000-0000-4000-8000-000000000002"})
		}},
	}
	for _, c := range cases {
		doc, err := c.sign()
		if err != nil {
			t.Fatalf("%s: %v", c.domain, err)
		}
		for _, d := range []string{DomainResult, DomainTrustResult, DomainStatus} {
			msg := append(append([]byte(d), 0), doc.GetBody()...)
			if ok := ed25519.Verify(k.Public(), msg, doc.GetSignature()); ok != (d == c.domain) {
				t.Fatalf("body signed by the %s method verifies under %s: %v", c.domain, d, ok)
			}
		}
	}
	if doc, err := k.SignStatus(nil); err == nil || doc != nil {
		t.Fatal("typed nil status body was signed")
	}
}
