package main

// Fixture builder for the install phase A tests (issue #108 part 1a). It
// builds a whole synthetic server under t.TempDir(): local account files,
// the R30 prerequisites, an enrollment bundle and an install bundle whose
// keyset, catalog and release are signed with keys generated at runtime.
// The test user stands in for root and for warden-agent. Token-shaped and
// secret-shaped values are built at runtime from fragments.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

const (
	testArch    = "amd64"
	enrollPath  = "/root/warden-enroll.json"
	bundlePath  = "/root/install-bundle"
	enrollRel   = "root/warden-enroll.json"
	bundleRel   = "root/install-bundle"
	outboxLimit = 96 << 20 // OUTBOX_STORAGE_BUDGET (agent-packaging R28)

	// Written out independently of the trustdoc constants.
	litKeyset  = "warden/v1/envelope-keyset\x00"
	litCatalog = "warden/v1/playbook-catalog\x00"
	litRelease = "warden/v1/software-release\x00"

	keysetSeq  = 5
	catalogSeq = 3
	releaseSeq = 7
)

var testNow = time.Unix(1_800_000_000, 0)

func mustRand(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func newEd(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newEC(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func spki(t testing.TB, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func newCADER(t testing.TB, cn string) []byte {
	t.Helper()
	k := newEd(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func signedDoc(t testing.TB, keyID, body, sig []byte) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(&wardenv1.SignedDocument{KeyId: keyID, Body: body, Signature: sig})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func marshal(t testing.TB, m proto.Message) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func signEd(t testing.TB, k ed25519.PrivateKey, domain string, m proto.Message) []byte {
	t.Helper()
	body := marshal(t, m)
	return signedDoc(t, sum(spki(t, k.Public())), body, ed25519.Sign(k, append([]byte(domain), body...)))
}

func signEC(t testing.TB, k *ecdsa.PrivateKey, domain string, m proto.Message) []byte {
	t.Helper()
	body := marshal(t, m)
	h := sha256.Sum256(append([]byte(domain), body...))
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return signedDoc(t, sum(spki(t, &k.PublicKey)), body, sig)
}

// world is one synthetic server. Tests change its fields, then call build.
type world struct {
	t    *testing.T
	root string

	rootKey   ed25519.PrivateKey
	ksSigner  ed25519.PrivateKey // default rootKey
	relKey    *ecdsa.PrivateKey
	catSigner *ecdsa.PrivateKey // default relKey
	relSigner *ecdsa.PrivateKey // default relKey
	cpDER     []byte            // the CA the keyset carries
	enrollCA  []byte            // the CA the enrollment bundle carries (default cpDER)

	ks  *wardenv1.KeysetBody
	cat *wardenv1.CatalogBody
	// relMut runs after the artifacts are filled from bins.
	relMut func(*wardenv1.ReleaseBody)
	bins   map[string][]byte
	// fileMut rewrites a bundle file's bytes after signing.
	fileMut map[string]func([]byte) []byte

	token, secretB64 string
	enroll           map[string]any

	agentUID, agentGID, ipcGID int
	passwd, group, shadow      []string

	flags  map[string]string
	outbox outboxFS

	// files are the bundle files as written, after build.
	files map[string][]byte
}

func newWorld(t *testing.T) *world {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("the fixture uses the test's own uid as the warden-agent uid, which R1 forbids for uid 0")
	}
	w := &world{t: t, root: t.TempDir(), rootKey: newEd(t), relKey: newEC(t), fileMut: map[string]func([]byte) []byte{}}
	w.ksSigner, w.catSigner, w.relSigner = w.rootKey, w.relKey, w.relKey
	w.cpDER = newCADER(t, "Fake Control Plane CA")
	w.enrollCA = w.cpDER

	now := testNow.Unix()
	keys := []*wardenv1.KeyEntry{
		{Role: wardenv1.KeyRole_KEY_ROLE_ENVELOPE, PublicKey: newEd(t).Public().(ed25519.PublicKey), NotBefore: now - 1000, NotAfter: now + 1000},
		{Role: wardenv1.KeyRole_KEY_ROLE_MANIFEST, PublicKey: newEd(t).Public().(ed25519.PublicKey), NotBefore: now - 1000, NotAfter: now + 1000},
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i].PublicKey, keys[j].PublicKey) < 0 })
	w.ks = &wardenv1.KeysetBody{
		FormatVersion: 1, Sequence: keysetSeq, SignedAt: now - 10, Keys: keys,
		ControlplaneCas: []*wardenv1.CaEntry{{Fingerprint: sum(w.cpDER), NotBefore: now - 1000, NotAfter: now + 1000}},
		ReleaseKeys:     [][]byte{spki(t, &w.relKey.PublicKey)},
	}
	w.cat = &wardenv1.CatalogBody{
		FormatVersion: 1, Sequence: catalogSeq, PublishedAt: now - 10,
		Entries: []*wardenv1.CatalogEntry{{
			PlaybookId: "disk-cleanup", Version: "1.4.0", Digest: bytes.Repeat([]byte{0x61}, 32),
			Steps: []*wardenv1.CatalogStep{
				{StepId: "check", AllowedPrimitives: []wardenv1.Primitive{1, 2}, RollbackKind: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE},
				{StepId: "clean", AllowedPrimitives: []wardenv1.Primitive{17}, RollbackKind: wardenv1.RollbackKind_ROLLBACK_KIND_HOUSEKEEPING},
			},
			MaxRisk: wardenv1.Risk_RISK_MEDIUM, AutonomyCeiling: wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L2,
			MaxActStepsPerHour: proto.Uint32(10),
		}},
	}
	w.bins = map[string][]byte{}
	for _, n := range binaryNames(testArch) {
		w.bins[n] = []byte("FAKE-BINARY-" + n + "-123")
	}

	w.token = "wdn" + "1_" + base64.RawURLEncoding.EncodeToString(mustRand(t, 32))
	w.secretB64 = base64.StdEncoding.EncodeToString(mustRand(t, 32))
	sid := mustRand(t, 16)
	sid[6], sid[8] = sid[6]&0x0f|0x40, sid[8]&0x3f|0x80
	h := hex.EncodeToString(sid)
	w.enroll = map[string]any{
		"format_version":          1,
		"kind":                    "enroll",
		"server_id":               h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32],
		"token":                   w.token,
		"expires_at":              testNow.Add(24 * time.Hour).Unix(),
		"agent_ca":                certPEM(newCADER(t, "Fake Agent CA")),
		"manifest":                base64.StdEncoding.EncodeToString([]byte("FAKE-SIGNED-MANIFEST-123")),
		"enroll_endpoint":         "enroll.lab.example.test:8443",
		"agent_endpoint":          "agent.lab.example.test:9443",
		"server_name":             "cp.lab.example.test",
		"executor_binding_secret": w.secretB64,
	}

	w.agentUID, w.agentGID = os.Getuid(), os.Getgid()
	w.ipcGID = 64000
	if w.ipcGID == w.agentGID {
		w.ipcGID++
	}
	w.setAccounts()

	w.flags = map[string]string{
		argEnroll: enrollPath, argBundle: bundlePath,
		argFP:    hex.EncodeToString(sum(spki(t, w.rootKey.Public()))),
		argMinKS: strconv.Itoa(keysetSeq), argMinCat: strconv.Itoa(catalogSeq), argMinRel: strconv.Itoa(releaseSeq),
	}
	w.outbox = outboxFS{totalBytes: outboxLimit, separate: true}
	return w
}

// setAccounts renders account files that satisfy R1–R3 for the current
// agent uid and gids. Tests edit the slices afterwards.
func (w *world) setAccounts() {
	u, g, i := strconv.Itoa(w.agentUID), strconv.Itoa(w.agentGID), strconv.Itoa(w.ipcGID)
	w.passwd = []string{
		"root:x:0:0:root:/root:/bin/bash",
		"mysql:x:" + strconv.Itoa(w.agentUID+100) + ":" + strconv.Itoa(w.agentGID+100) + ":MySQL:/nonexistent:/bin/false",
		"warden-agent:x:" + u + ":" + g + ":Warden agent:/nonexistent:/usr/sbin/nologin",
	}
	w.group = []string{
		"root:x:0:",
		"mysql:x:" + strconv.Itoa(w.agentGID+100) + ":",
		"warden-agent:x:" + g + ":",
		"warden-ipc:x:" + i + ":warden-agent",
	}
	w.shadow = []string{"root:*:19000:0:99999:7:::", "mysql:!:19000::::::", "warden-agent:!:19000::::::"}
}

var componentOf = map[string]wardenv1.ArtifactComponent{
	"warden-agent-":    wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_AGENT,
	"warden-executor-": wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_EXECUTOR,
	"warden-admin-":    wardenv1.ArtifactComponent_ARTIFACT_COMPONENT_ADMIN_TOOL,
}

func (w *world) releaseBody() *wardenv1.ReleaseBody {
	r := &wardenv1.ReleaseBody{FormatVersion: 1, Product: "warden-agent", Version: "2.0.0", ReleaseSequence: releaseSeq, ReleasedAt: testNow.Unix() - 10}
	for name, b := range w.bins {
		c := componentOf[strings.TrimSuffix(name, testArch)]
		r.Artifacts = append(r.Artifacts, &wardenv1.Artifact{Component: c, Arch: wardenv1.ArtifactArch_ARTIFACT_ARCH_AMD64, Sha256: sum(b), Size: uint64(len(b))})
	}
	sort.Slice(r.Artifacts, func(i, j int) bool { return r.Artifacts[i].Component < r.Artifacts[j].Component })
	if w.relMut != nil {
		w.relMut(r)
	}
	return r
}

func (w *world) path(rel string) string { return filepath.Join(w.root, rel) }

func (w *world) mkdir(rel string, mode os.FileMode) {
	w.t.Helper()
	p := w.path(rel)
	if err := os.MkdirAll(p, mode); err != nil {
		w.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) write(rel string, b []byte, mode os.FileMode) {
	w.t.Helper()
	if err := os.WriteFile(w.path(rel), b, mode); err != nil {
		w.t.Fatal(err)
	}
	if err := os.Chmod(w.path(rel), mode); err != nil {
		w.t.Fatal(err)
	}
}

func lines(l []string) []byte { return []byte(strings.Join(l, "\n") + "\n") }

// build writes the server tree: R30 prerequisites, account files and both
// bundles. Nothing of a previous installation (R19) exists.
func (w *world) build() *world {
	t := w.t
	t.Helper()
	for _, d := range []string{"etc", "etc/systemd", "etc/systemd/system", "usr", "usr/local", "usr/local/sbin", "usr/local/libexec", "var", "var/lib"} {
		w.mkdir(d, 0o755)
	}
	w.mkdir("root", 0o700)
	w.mkdir("var/lib/warden-agent", 0o700)
	w.mkdir("var/lib/warden-agent/outbox", 0o755)
	w.write("etc/passwd", lines(w.passwd), 0o644)
	w.write("etc/group", lines(w.group), 0o644)
	w.write("etc/shadow", lines(w.shadow), 0o640)
	w.write("var/lib/warden-agent-outbox.img", []byte("FAKE-EXT4-IMAGE"), 0o600)
	// R1's log directory as Ubuntu ships it: /var/log root:syslog 0775,
	// /var/log/nginx 0755, both logs 0640 (acl_linux_test.go).
	w.mkdir("var/log", 0o775)
	w.mkdir("var/log/nginx", 0o755)
	w.write("var/log/nginx/error.log", []byte("FAKE-NGINX-ERROR-LOG line 1\n"), 0o640)
	w.write("var/log/nginx/access.log", []byte("FAKE-NGINX-ACCESS-LOG 192.0.2.1 GET /\n"), 0o640)

	w.enroll["controlplane_ca"] = certPEM(w.enrollCA)
	eb, err := json.Marshal(w.enroll)
	if err != nil {
		t.Fatal(err)
	}
	w.write(enrollRel, eb, 0o600)

	w.files = map[string][]byte{
		fileRootKey: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki(t, w.rootKey.Public())}),
		fileKeyset:  signEd(t, w.ksSigner, litKeyset, w.ks),
		fileCatalog: signEC(t, w.catSigner, litCatalog, w.cat),
		fileRelease: signEC(t, w.relSigner, litRelease, w.releaseBody()),
	}
	for n, b := range w.bins {
		w.files[n] = b
	}
	for n, mut := range w.fileMut {
		w.files[n] = mut(bytes.Clone(w.files[n]))
	}
	w.mkdir(bundleRel, 0o700)
	for n, b := range w.files {
		mode := os.FileMode(0o644)
		if strings.HasPrefix(n, "warden-") {
			mode = 0o755
		}
		w.write(filepath.Join(bundleRel, n), b, mode)
	}
	return w
}

func (w *world) env() env {
	return env{
		root:    w.root,
		rootUID: os.Getuid(),
		now:     func() time.Time { return testNow },
		arch:    testArch,
		outboxFS: func(int, int) (outboxFS, error) {
			return w.outbox, nil
		},
		homeWritable: notWritable,
		rootGID:      os.Getgid(),
		rand:         rand.Reader,
		afterWrite:   nil,
	}
}

func (w *world) args() []string { return argv(w.flags) }

// acct is the accounts value checkAccounts finds for the world, with the
// agent uid moved by uidDelta.
func (w *world) acct(uidDelta int) accounts {
	// #nosec G115 -- ids come from os.Getuid/Getgid and small constants
	return accounts{AgentUID: uint32(w.agentUID + uidDelta), AgentGID: uint32(w.agentGID), IPCGID: uint32(w.ipcGID)}
}

// tamperSignedDoc decodes a SignedDocument, lets mut change it and
// re-encodes it, so a test flips exactly the byte it means to.
func tamperSignedDoc(t testing.TB, mut func(*wardenv1.SignedDocument)) func([]byte) []byte {
	return func(raw []byte) []byte {
		var d wardenv1.SignedDocument
		if err := proto.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		mut(&d)
		return marshal(t, &d)
	}
}

// Filesystem snapshot: paths, types, modes, owners, sizes, mtimes, link
// targets and content hashes. Proves phase A wrote, renamed and removed
// nothing.

type node struct {
	mode     fs.FileMode
	size     int64
	mtime    int64
	uid, gid uint32
	nlink    uint64
	link     string
	hash     string
}

func statT(fi fs.FileInfo) (*syscall.Stat_t, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return st, ok
}

func snapshot(t *testing.T, dir string) map[string]node {
	t.Helper()
	out := map[string]node{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		n := node{mode: fi.Mode(), size: fi.Size(), mtime: fi.ModTime().UnixNano()}
		if st, ok := statT(fi); ok {
			n.uid, n.gid, n.nlink = st.Uid, st.Gid, uint64(st.Nlink)
		}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			n.link, err = os.Readlink(p)
		case fi.Mode().IsRegular():
			var b []byte
			b, err = os.ReadFile(p) // #nosec G304 G122 -- the test's own temporary root
			n.hash = fmt.Sprintf("%x", sha256.Sum256(b))
		}
		out[p] = n
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func assertUnchanged(t *testing.T, before, after map[string]node) {
	t.Helper()
	var diffs []string
	for p, a := range after {
		if b, ok := before[p]; !ok {
			diffs = append(diffs, "created "+p)
		} else if b != a {
			diffs = append(diffs, "changed "+p)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			diffs = append(diffs, "removed "+p)
		}
	}
	slices.Sort(diffs)
	for _, d := range diffs {
		t.Error(d)
	}
}

// run is the refusal helper: it calls install with the world's env and
// arguments, asserts that the tree is unchanged (write-before-verify, R33
// phase A) and that the output never holds the token or the binding
// secret, and returns install's error. Successful and phase B runs use
// runB, which does not assert an unchanged tree.
func (w *world) run(t *testing.T) error {
	t.Helper()
	return w.runWith(t, w.env(), w.args())
}

func (w *world) runWith(t *testing.T, e env, args []string) error {
	t.Helper()
	before := snapshot(t, w.root)
	var out bytes.Buffer
	err := install(e, args, &out, &out)
	if err == nil {
		t.Error("install succeeded in a run that expects a refusal")
	}
	assertUnchanged(t, before, snapshot(t, w.root))
	w.assertNoSecret(t, out.String())
	if err != nil {
		w.assertNoSecret(t, err.Error())
	}
	return err
}

// runB calls install for a run that may write (success or a phase B
// stop). It asserts only that neither output nor the error holds the
// token or the binding secret.
func (w *world) runB(t *testing.T, e env) (stdout, stderr string, err error) {
	t.Helper()
	var o, s bytes.Buffer
	err = install(e, w.args(), &o, &s)
	w.assertNoSecret(t, o.String()+s.String())
	if err != nil {
		w.assertNoSecret(t, err.Error())
	}
	return o.String(), s.String(), err
}

func (w *world) assertNoSecret(t *testing.T, s string) {
	t.Helper()
	for _, v := range []string{w.token, w.token[5:], w.secretB64} {
		if strings.Contains(s, v) {
			t.Error("output or error contains the token or the binding secret")
		}
	}
}

// testState is an empty installState whose descriptors close with t.
func testState(t *testing.T) *installState {
	s := newInstallState()
	t.Cleanup(s.fd.close)
	return s
}

// checkedState runs checkAgentState for the accounts a, as phase A step 5
// does, and returns the state holding its descriptors.
func checkedState(t *testing.T, e env, a accounts) (*installState, error) {
	s := testState(t)
	s.acct = a
	return s, checkAgentState(e, s)
}
