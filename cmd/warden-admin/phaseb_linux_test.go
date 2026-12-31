package main

// Failure and attack tests for install phase B (issue #108 part 1b-i;
// agent-packaging §5.1 phase B, R22–R27, R33, §4.1, §4.3, §4.7,
// AC14–AC18a; agent-identity R34b, §4.7; executor-ipc R28, R52), and for
// round-6 item 18 (Go reviewer ruling, round 6, 2026-12-09: release-key.der
// is dropped and R21 step 4 is folded into step 5). Written before the
// implementation: against the stub of 2f103cd, which stops after phase A,
// every test here fails.
//
// Stops and races use env.afterWrite, the seam called after each phase B
// entry is durable. A SIGKILL variant would need a child process, which
// CLAUDE.md forbids here (no os.StartProcess, no os/exec), so it is left
// out (recorded decision); the seam stop leaves the same state a kill at
// that point would, minus temp files under other names, which the seam
// run also forbids.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	store "github.com/nofal82/warden-agent/internal/executorstore"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/trustdoc"
	"github.com/nofal82/warden-agent/internal/truststate"
)

const (
	unitDir     = "etc/systemd/system"
	unitAgent   = unitDir + "/warden-agent.service"
	unitExec    = unitDir + "/warden-executor.service"
	unitMount   = unitDir + `/var-lib-warden\x2dagent-outbox.mount`
	seedRel     = "etc/warden-executor/result-key.seed"
	bindingRel  = "etc/warden-agent/executor-binding"
	identityRel = "var/lib/warden-agent/identity"
	tokenRel    = identityRel + "/token"
	queueRel    = "var/lib/warden-agent/outbox/queue"
	// executor-ipc R52's domain, written out independently of identity.
	litBindingContext = "warden/v1/executor-key-binding"
)

var unitRels = []string{unitAgent, unitExec, unitMount}

func isUnit(rel string) bool { return strings.HasPrefix(rel, unitDir+"/") }

// seedReader hands out b, then fails with err: a reader that over-reads
// or reads short is caught.
type seedReader struct {
	b   []byte
	err error
}

func (r *seedReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, r.err
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// wantEntry is one phase B entry as §4.1, §4.3 and §4.7 give it.
type wantEntry struct {
	step  int // §5.1 phase B step, 1–6
	dir   bool
	mode  fs.FileMode
	agent bool // owned by warden-agent; otherwise root
	data  []byte
	check func(t *testing.T, b []byte) // replaces the data comparison
}

func readFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p) // #nosec G304 -- the test's own temporary root or the repository
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// wantTree is every path phase B creates, relative to the root.
func (w *world) wantTree(t *testing.T) map[string]wantEntry {
	t.Helper()
	dir := func(step int, mode fs.FileMode) wantEntry { return wantEntry{step: step, dir: true, mode: mode} }
	file := func(step int, mode fs.FileMode, b []byte) wantEntry {
		return wantEntry{step: step, mode: mode, data: b}
	}
	sid := []byte(w.enroll["server_id"].(string))
	m := map[string]wantEntry{
		"usr/local/libexec/warden":                 dir(1, 0o755),
		"usr/local/libexec/warden/warden-agent":    file(1, 0o755, w.bins["warden-agent-"+testArch]),
		"usr/local/libexec/warden/warden-executor": file(1, 0o755, w.bins["warden-executor-"+testArch]),
		"usr/local/sbin/warden-admin":              file(1, 0o700, w.bins["warden-admin-"+testArch]),

		"etc/warden-executor":                      dir(2, 0o700),
		"etc/warden-executor/executor.conf":        file(2, 0o400, fmt.Appendf(nil, "agent_uid=%d\nsocket_gid=%d\n", w.agentUID, w.ipcGID)),
		"etc/warden-executor/server-id":            file(2, 0o400, sid),
		"etc/warden-executor/root-key.pub":         file(2, 0o600, w.files[fileRootKey]),
		"etc/warden-executor/envelope-keys":        dir(2, 0o700),
		"etc/warden-executor/envelope-keys/keyset": file(2, 0o600, w.files[fileKeyset]),
		"etc/warden-executor/catalog":              file(2, 0o600, w.files[fileCatalog]),
		seedRel: {step: 2, mode: 0o400, check: func(t *testing.T, b []byte) {
			if len(b) != ed25519.SeedSize {
				t.Errorf("result-key.seed is %d bytes, want 32", len(b))
			}
		}},

		"var/lib/warden-executor":                     dir(3, 0o700),
		"var/lib/warden-executor/envelopes":           dir(3, 0o700),
		"var/lib/warden-executor/envelopes/by-action": dir(3, 0o700),
		"var/lib/warden-executor/envelopes/by-key":    dir(3, 0o700),
		"var/lib/warden-executor/envelopes/watermark": {step: 3, mode: 0o600, check: func(t *testing.T, b []byte) {
			wm, err := store.DecodeWatermark(b)
			if err != nil || wm.GetWatermarkState() != wardenv1.WatermarkState_WATERMARK_STATE_INITIAL {
				t.Errorf("watermark = %v, %v; want INITIAL", wm, err)
			}
		}},
		"var/lib/warden-executor/trust-state":      {step: 3, mode: 0o600, check: w.checkTrustState},
		"var/lib/warden-executor/trust-state.lock": file(3, 0o600, nil),

		"etc/warden-agent":                     dir(4, 0o755),
		"etc/warden-agent/server-id":           file(4, 0o644, sid),
		"etc/warden-agent/controlplane-ca.pem": file(4, 0o644, []byte(certPEM(w.enrollCA))),
		"etc/warden-agent/agent-ca.pem":        file(4, 0o644, []byte(w.enroll["agent_ca"].(string))),
		"etc/warden-agent/endpoints.json":      {step: 4, mode: 0o644, check: w.checkEndpoints},
		"etc/warden-agent/root-key.pub":        file(4, 0o644, w.files[fileRootKey]),
		bindingRel:                             {step: 4, mode: 0o644, check: w.checkBinding},

		identityRel:                    {step: 5, dir: true, mode: 0o700, agent: true},
		tokenRel:                       {step: 5, mode: 0o600, agent: true, data: []byte(w.token)},
		identityRel + "/token-expires": {step: 5, mode: 0o600, agent: true, data: []byte(strconv.FormatInt(w.enroll["expires_at"].(int64), 10))},
		queueRel:                       {step: 5, dir: true, mode: 0o700, agent: true},
	}
	// Always present: a bundle without a manifest is refused in phase A
	// (agent-packaging R22, Go reviewer round 7 item 37; issue #132).
	s, ok := w.enroll["manifest"].(string)
	if !ok {
		t.Fatal("fixture enrollment bundle carries no manifest; R22 refuses it in phase A")
	}
	man, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	m["etc/warden-agent/bundle-manifest"] = file(4, 0o644, man)
	for _, u := range unitRels {
		m[u] = file(6, 0o644, readFile(t, filepath.Join("..", "..", "packaging", "systemd", filepath.Base(u))))
	}
	return m
}

func (w *world) checkTrustState(t *testing.T, b []byte) {
	ts, err := truststate.ParseTrustState(b)
	if err != nil {
		t.Errorf("trust-state does not decode: %v", err)
		return
	}
	rec := func(name string, r *wardenv1.TrustRecord, seq uint64, signed []byte) {
		if r.GetSequenceState() != wardenv1.SequenceState_SEQUENCE_STATE_RECORDED || r.GetSequence() != seq ||
			r.GetHashState() != wardenv1.HashState_HASH_STATE_KNOWN || !bytes.Equal(r.GetHash(), sum(signed)) {
			t.Errorf("trust-state %s = %v, want RECORDED %d, KNOWN SHA-256 of the signed file", name, r, seq)
		}
	}
	rec("keyset", ts.GetKeyset(), keysetSeq, w.files[fileKeyset])
	rec("catalog", ts.GetCatalog(), catalogSeq, w.files[fileCatalog])
	m := ts.GetManifest()
	switch {
	case ts.GetFormatVersion() != 1:
		t.Errorf("trust-state format %d, want 1", ts.GetFormatVersion())
	case m.GetSequenceState() != wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED || m.GetHashState() != wardenv1.HashState_HASH_STATE_UNKNOWN:
		t.Errorf("trust-state manifest = %v, want NONE_ACCEPTED + UNKNOWN (R22)", m)
	case ts.GetRecoveryState() != wardenv1.RecoveryState_RECOVERY_STATE_NO_RECOVERY || ts.GetFloorState() != wardenv1.FloorState_FLOOR_STATE_NO_FLOOR:
		t.Errorf("trust-state recovery %v floor %v, want NO_RECOVERY, NO_FLOOR", ts.GetRecoveryState(), ts.GetFloorState())
	case len(ts.GetFrozen()) != 0 || len(ts.GetUnfrozen()) != 0:
		t.Error("trust-state frozen or unfrozen list not empty")
	}
}

func (w *world) checkEndpoints(t *testing.T, b []byte) {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Errorf("endpoints.json: %v", err)
		return
	}
	want := map[string]any{}
	for _, k := range []string{"enroll_endpoint", "agent_endpoint", "server_name"} {
		want[k] = w.enroll[k]
	}
	if !maps.Equal(m, want) {
		t.Errorf("endpoints.json = %v, want exactly %v", m, want)
	}
	if _, err := identity.ParseEndpoints(b); err != nil {
		t.Errorf("endpoints.json refused by the agent's parser: %v", err)
	}
}

// checkBinding: result public key of the seed on disk, then the R52 MAC
// recomputed here from the bundle's secret.
func (w *world) checkBinding(t *testing.T, b []byte) {
	seed, err := os.ReadFile(w.path(seedRel))
	if err != nil {
		t.Errorf("executor-binding exists but the seed does not (R25: after the seed): %v", err)
		return
	}
	if len(seed) != ed25519.SeedSize {
		return // reported by the seed's own check
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	secret, err := base64.StdEncoding.DecodeString(w.secretB64)
	if err != nil {
		t.Fatal(err)
	}
	h := hmac.New(sha256.New, secret)
	h.Write([]byte(litBindingContext))
	h.Write([]byte{0})
	h.Write([]byte(w.enroll["server_id"].(string)))
	h.Write(pub)
	if want := h.Sum(bytes.Clone(pub)); !bytes.Equal(b, want) {
		t.Errorf("executor-binding (%d bytes) is not public key || R52 MAC (64 bytes)", len(b))
	}
}

// checkEntry: type, mode (special bits included), owner, group, one link
// for a file, and content.
func (w *world) checkEntry(t *testing.T, rel string, we wantEntry) {
	t.Helper()
	fi, err := os.Lstat(w.path(rel))
	if err != nil {
		t.Errorf("%s: %v", rel, err)
		return
	}
	switch {
	case we.dir && !fi.IsDir(), !we.dir && !fi.Mode().IsRegular():
		t.Errorf("%s has type %v, want dir=%v", rel, fi.Mode().Type(), we.dir)
		return
	}
	if got := fi.Mode() & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky); got != we.mode {
		t.Errorf("%s has mode %v, want %v", rel, got, we.mode)
	}
	uid, gid := os.Getuid(), os.Getgid()
	if we.agent {
		uid, gid = w.agentUID, w.agentGID
	}
	if st, ok := statT(fi); !ok || int(st.Uid) != uid || int(st.Gid) != gid || !we.dir && st.Nlink != 1 {
		t.Errorf("%s: owner, group or link count wrong", rel)
	}
	if we.dir {
		return
	}
	b := readFile(t, w.path(rel))
	if we.check != nil {
		we.check(t, b)
	} else if !bytes.Equal(b, we.data) {
		t.Errorf("%s holds other bytes than the expected %d", rel, len(we.data))
	}
}

// phaseBDiff returns the paths created between two snapshots, relative to
// root. A pre-existing directory may gain entries (mtime, size, links)
// but keeps type, mode and owner; any other pre-existing entry must be
// unchanged, and only the paths in gone may disappear (and must).
func phaseBDiff(t *testing.T, root string, before, after map[string]node, gone ...string) []string {
	t.Helper()
	var created []string
	for p, a := range after {
		rel, err := filepath.Rel(root, p)
		if err != nil {
			t.Fatal(err)
		}
		b, ok := before[p]
		switch {
		case !ok:
			created = append(created, rel)
		case slices.Contains(gone, rel):
			t.Errorf("%s still exists", rel)
		case b.mode.IsDir() && (a.mode != b.mode || a.uid != b.uid || a.gid != b.gid):
			t.Errorf("pre-existing directory %s changed mode or owner", rel)
		case !b.mode.IsDir() && a != b:
			t.Errorf("pre-existing %s changed", rel)
		}
	}
	for p := range before {
		rel, _ := filepath.Rel(root, p)
		if _, ok := after[p]; !ok && !slices.Contains(gone, rel) {
			t.Errorf("pre-existing %s removed", rel)
		}
	}
	slices.Sort(created)
	return created
}

// recordOrder runs one full install in a world of its own and returns the
// afterWrite calls in order.
func recordOrder(t *testing.T) []string {
	t.Helper()
	w := newWorld(t).build()
	e := w.env()
	var order []string
	e.afterWrite = func(rel string) error { order = append(order, rel); return nil }
	if _, stderr, err := w.runB(t, e); err != nil {
		t.Fatalf("reference install = %v (stderr %q)", err, stderr)
	}
	return order
}

func entryBefore(t *testing.T, order []string, rel string) string {
	t.Helper()
	i := slices.Index(order, rel)
	if i < 1 {
		t.Fatalf("%s is not a later phase B entry: %q", rel, order)
	}
	return order[i-1]
}

// assertStopped: after a refusal or stop in phase B, the enrollment bundle
// is still there unchanged, stderr says it holds a live token (R27), and
// the units listed are absent.
func (w *world) assertStopped(t *testing.T, stderr string, bundle []byte, noUnits ...string) {
	t.Helper()
	if got, err := os.ReadFile(w.path(enrollRel)); err != nil || !bytes.Equal(got, bundle) {
		t.Errorf("enrollment bundle not left in place after a stop: %v", err)
	}
	if !strings.Contains(stderr, "live token") {
		t.Errorf("stderr does not say the bundle still holds a live token: %q", stderr)
	}
	for _, u := range noUnits {
		if _, err := os.Lstat(w.path(u)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("unit %s exists after a stop (R23, AC15): %v", u, err)
		}
	}
}

// Case P1 (R22–R27, AC17, AC18, AC18a, item 18): a full install from a
// bundle without release-key.der. Every path, owner, mode, link count and
// content; the exact set of entries; the §5.1 order; the seed is exactly
// the 32 bytes of env.rand; the secret and the seed are written nowhere
// else, the token only in identity/token; the bundle is unlinked; stdout
// has the fingerprint and the root steps and no secret.
func TestInstallWritesPhaseB(t *testing.T) {
	t.Parallel()
	w := newWorld(t).build()
	if _, err := os.Lstat(w.path(filepath.Join(bundleRel, "release-key.der"))); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("fixture bundle still carries release-key.der")
	}
	seed := mustRand(t, ed25519.SeedSize)
	e := w.env()
	e.rand = &seedReader{b: bytes.Clone(seed), err: errors.New("FAKE-RNG-EXHAUSTED: read past 32 bytes")}
	var order []string
	e.afterWrite = func(rel string) error { order = append(order, rel); return nil }
	pre := snapshot(t, w.root)
	stdout, stderr, err := w.runB(t, e)
	if err != nil {
		t.Fatalf("install = %v (stderr %q)", err, stderr)
	}
	post := snapshot(t, w.root)
	created := phaseBDiff(t, w.root, pre, post, enrollRel)
	want := w.wantTree(t)
	if keys := slices.Sorted(maps.Keys(want)); !slices.Equal(created, keys) {
		t.Errorf("created %q\nwant      %q", created, keys)
	}
	for rel, we := range want {
		w.checkEntry(t, rel, we)
	}
	if got, _ := os.ReadFile(w.path(seedRel)); !bytes.Equal(got, seed) {
		t.Error("result-key.seed is not the 32 bytes read from env.rand (R24)")
	}

	t.Run("order", func(t *testing.T) {
		if sorted := slices.Sorted(slices.Values(order)); !slices.Equal(sorted, slices.Sorted(maps.Keys(want))) {
			t.Fatalf("afterWrite entries %q are not each phase B entry once", order)
		}
		idx := map[string]int{}
		for i, rel := range order {
			idx[rel] = i
		}
		for i, rel := range order {
			if i > 0 && want[rel].step < want[order[i-1]].step {
				t.Errorf("%s (step %d) after %s (step %d): not §5.1 order", rel, want[rel].step, order[i-1], want[order[i-1]].step)
			}
			if p, ok := idx[filepath.Dir(rel)]; ok && p > i {
				t.Errorf("%s written before its directory", rel)
			}
			switch {
			case want[rel].step == 2 && i > idx[seedRel]:
				t.Errorf("%s after the seed: the seed ends step 2", rel)
			case want[rel].step == 4 && i > idx[bindingRel]:
				t.Errorf("%s after executor-binding, which is written last (R25)", rel)
			}
		}
	})

	t.Run("secrets", func(t *testing.T) {
		secret, err := base64.StdEncoding.DecodeString(w.secretB64)
		if err != nil {
			t.Fatal(err)
		}
		forms := [][]byte{secret, []byte(w.secretB64), []byte(hex.EncodeToString(secret)),
			[]byte(base64.RawStdEncoding.EncodeToString(secret)), []byte(base64.URLEncoding.EncodeToString(secret)),
			[]byte(base64.RawURLEncoding.EncodeToString(secret))}
		for p, n := range post {
			if !n.mode.IsRegular() {
				continue
			}
			rel, _ := filepath.Rel(w.root, p)
			b := readFile(t, p)
			for _, f := range forms {
				if bytes.Contains(b, f) {
					t.Errorf("%s holds the executor binding secret (R25, AC17)", rel)
				}
			}
			if rel != tokenRel && bytes.Contains(b, []byte(w.token)) {
				t.Errorf("%s holds the token", rel)
			}
			if rel != seedRel && (bytes.Contains(b, seed) || bytes.Contains(b, []byte(hex.EncodeToString(seed)))) {
				t.Errorf("%s holds a copy of the result seed (R24)", rel)
			}
		}
		out := stdout + stderr
		for _, f := range append(forms, []byte(hex.EncodeToString(seed)), []byte(base64.StdEncoding.EncodeToString(seed))) {
			if strings.Contains(out, string(f)) {
				t.Error("output holds the binding secret or the seed")
			}
		}
	})

	t.Run("stdout", func(t *testing.T) {
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if !strings.Contains(stdout, hex.EncodeToString(sum(pub))) {
			t.Error("stdout lacks the result-key fingerprint (R24, R27)")
		}
		last := -1
		for _, step := range []string{"systemctl daemon-reload", "systemctl enable --now warden-executor.service", "systemctl enable --now warden-agent.service"} {
			i := strings.Index(stdout, step)
			if i <= last {
				t.Errorf("stdout lacks %q after the previous root step (§5.2)", step)
			}
			last = i
		}
		if !strings.Contains(strings.ToLower(stdout), "other cop") {
			t.Error("stdout does not tell root to remove every other copy of the bundle (R27)")
		}
	})
}

// Case P2 (R23, R33, AC15): for every phase B entry k, a stop right after
// k leaves no unit before the units step, the enrollment bundle in place,
// and every path that exists either absent or complete (final bytes, mode
// and owner): nothing that was not reported finished, so no temp file.
func TestInstallStopAfterEachEntryLeavesNothingThatStarts(t *testing.T) {
	t.Parallel()
	order := recordOrder(t)
	firstUnit := slices.IndexFunc(order, isUnit)
	if firstUnit < 0 {
		t.Fatalf("no unit among the phase B entries %q", order)
	}
	for k := range order {
		t.Run(fmt.Sprintf("%02d %s", k, order[k]), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			bundle := readFile(t, w.path(enrollRel))
			e := w.env()
			var seen []string
			e.afterWrite = func(rel string) error {
				seen = append(seen, rel)
				switch {
				case len(seen) == k+1:
					return errors.New("FAKE-STOP")
				case len(seen) > k+1:
					t.Errorf("afterWrite(%s) after a stop", rel)
				}
				return nil
			}
			pre := snapshot(t, w.root)
			_, stderr, err := w.runB(t, e)
			if !errors.Is(err, errWrite) {
				t.Fatalf("install stopped after %s = %v, want errWrite", order[k], err)
			}
			want := w.wantTree(t)
			for _, rel := range phaseBDiff(t, w.root, pre, snapshot(t, w.root)) {
				we, ok := want[rel]
				if !ok || !slices.Contains(seen, rel) {
					t.Errorf("%s exists but is not a finished phase B entry (temp file?)", rel)
					continue
				}
				w.checkEntry(t, rel, we)
			}
			var noUnits []string
			if k < firstUnit {
				noUnits = unitRels
			}
			w.assertStopped(t, stderr, bundle, noUnits...)
		})
	}
}

// Case P3 (R19, R23, R24, AC16, AC17; agent-identity R34b): after phase A,
// an entry planted at a phase B target name just before its write makes
// install refuse with errPrevious and never write through a symlink.
func TestInstallRefusesEntryPlantedDuringPhaseB(t *testing.T) {
	t.Parallel()
	order := recordOrder(t)
	firstUnit := order[slices.IndexFunc(order, isUnit)]
	plantFile := func(w *world, at string) { w.write(at, []byte("FAKE-PLANTED"), 0o600) }
	plantDir := func(w *world, at string) { w.mkdir(at, 0o700) }
	symlinkTo := func(target string) func(*world, string) {
		return func(w *world, at string) {
			if err := os.Symlink(w.path(target), w.path(at)); err != nil {
				w.t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name, at, victim string
		plant            func(*world, string)
	}{
		{"etc/warden-executor as a symlink to a root directory", "etc/warden-executor", "victim", symlinkTo("victim")},
		{"executor.conf as a regular file", "etc/warden-executor/executor.conf", "", plantFile},
		{"result-key.seed as a symlink to etc/passwd", seedRel, "etc/passwd", symlinkTo("etc/passwd")},
		{"executor-binding as a regular file", bindingRel, "", plantFile},
		{"identity as a symlink to etc", identityRel, "etc", symlinkTo("etc")},
		{"identity/token as a symlink to etc/passwd", tokenRel, "etc/passwd", symlinkTo("etc/passwd")},
		{"outbox/queue as a directory", queueRel, "", plantDir},
		{"first unit as a symlink to etc/passwd", firstUnit, "etc/passwd", symlinkTo("etc/passwd")},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			w.mkdir("victim", 0o755)
			w.write("victim/keep", []byte("FAKE-ROOT-FILE"), 0o644)
			bundle := readFile(t, w.path(enrollRel))
			trigger := entryBefore(t, order, c.at)
			var victim map[string]node
			e := w.env()
			e.afterWrite = func(rel string) error {
				if rel == trigger {
					c.plant(w, c.at)
					if c.victim != "" {
						victim = snapshot(t, w.path(c.victim))
					}
				}
				return nil
			}
			_, stderr, err := w.runB(t, e)
			if !errors.Is(err, errPrevious) {
				t.Fatalf("install with %s planted = %v, want errPrevious", c.at, err)
			}
			if victim == nil && c.victim != "" {
				t.Fatal("the plant never happened")
			}
			if c.victim != "" {
				assertUnchanged(t, victim, snapshot(t, w.path(c.victim)))
			}
			var noUnits []string
			for _, u := range unitRels {
				if u != c.at {
					noUnits = append(noUnits, u)
				}
			}
			w.assertStopped(t, stderr, bundle, noUnits...)
		})
	}
}

// Case P4 (R23, R30; agent-identity R34b): the agent can rename
// /var/lib/warden-agent and its outbox mount point after phase A. Phase B
// writes into the directory phase A checked (by descriptor) or refuses;
// it never writes through the new name.
func TestInstallAgentStateSwappedAfterPhaseA(t *testing.T) {
	t.Parallel()
	order := recordOrder(t)
	const agentDir = "var/lib/warden-agent"
	for _, c := range []struct {
		name, at, victim, landed string
		swap                     func(*world)
	}{
		{"state directory replaced by a symlink to a root directory", identityRel, "victim", agentDir + "-old/identity/token",
			func(w *world) { w.rename(agentDir, agentDir+"-old"); w.symlink(w.path("victim"), agentDir) }},
		{"state directory replaced by a new agent directory", identityRel, agentDir, agentDir + "-old/identity/token",
			func(w *world) {
				w.rename(agentDir, agentDir+"-old")
				w.mkdir(agentDir+"/outbox", 0o755)
				w.mkdir(agentDir, 0o700)
			}},
		{"outbox replaced by a symlink to a root directory", queueRel, "victim", agentDir + "/outbox-old/queue",
			func(w *world) {
				w.rename(agentDir+"/outbox", agentDir+"/outbox-old")
				w.symlink(w.path("victim"), agentDir+"/outbox")
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			w.mkdir("victim", 0o755)
			w.write("victim/keep", []byte("FAKE-ROOT-FILE"), 0o644)
			trigger := entryBefore(t, order, c.at)
			var victim map[string]node
			e := w.env()
			e.afterWrite = func(rel string) error {
				if rel == trigger && victim == nil {
					c.swap(w)
					victim = snapshot(t, w.path(c.victim))
				}
				return nil
			}
			_, _, err := w.runB(t, e)
			if victim == nil {
				t.Fatal("the swap never happened")
			}
			assertUnchanged(t, victim, snapshot(t, w.path(c.victim)))
			if err == nil {
				if _, serr := os.Lstat(w.path(c.landed)); serr != nil {
					t.Errorf("install succeeded but %s is not in the checked directory: %v", c.landed, serr)
				}
				return
			}
			for _, u := range unitRels {
				if _, serr := os.Lstat(w.path(u)); !errors.Is(serr, fs.ErrNotExist) {
					t.Errorf("install refused (%v) but unit %s exists", err, u)
				}
			}
		})
	}
}

func (w *world) rename(from, to string) {
	w.t.Helper()
	if err := os.Rename(w.path(from), w.path(to)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) symlink(target, at string) {
	w.t.Helper()
	if err := os.Symlink(target, w.path(at)); err != nil {
		w.t.Fatal(err)
	}
}

// Case P5 (R24): a short or failing random source stops install with
// errWrite before any seed, binding or unit exists. Recorded decision: the
// 32 bytes are read in full before the O_EXCL create, so a partial seed
// file never exists.
func TestInstallSeedFromRand(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		r    io.Reader
	}{
		{"31 bytes then EOF", &seedReader{b: bytes.Repeat([]byte{0x5a}, 31), err: io.EOF}},
		{"read error", &seedReader{err: errors.New("FAKE-RNG-FAILURE")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			bundle := readFile(t, w.path(enrollRel))
			e := w.env()
			e.rand = c.r
			_, stderr, err := w.runB(t, e)
			if !errors.Is(err, errWrite) {
				t.Fatalf("install = %v, want errWrite", err)
			}
			w.assertStopped(t, stderr, bundle, append([]string{seedRel, bindingRel}, unitRels...)...)
		})
	}
}

// Case P6 (R27): the enrollment bundle file is replaced after it was read.
// Install must not unlink the other file. Recorded decision: the refusal
// is errUnsafe (the file at the path is not the one read).
func TestInstallBundleReplacedBeforeUnlink(t *testing.T) {
	t.Parallel()
	order := recordOrder(t)
	last := order[len(order)-1]
	w := newWorld(t).build()
	other := []byte("FAKE-OTHER-FILE")
	e := w.env()
	e.afterWrite = func(rel string) error {
		if rel == last {
			w.rename(enrollRel, "root/enroll-read.json")
			w.write(enrollRel, other, 0o600)
		}
		return nil
	}
	_, _, err := w.runB(t, e)
	if !errors.Is(err, errUnsafe) {
		t.Errorf("install = %v, want errUnsafe", err)
	}
	if got, rerr := os.ReadFile(w.path(enrollRel)); rerr != nil || !bytes.Equal(got, other) {
		t.Errorf("the replacement file at the bundle path was removed or changed: %v", rerr)
	}
}

// Case P7 (item 18, Go reviewer ruling, round 6, 2026-12-09): a release
// signed by an ECDSA key the keyset does not carry is RELEASE_INVALID,
// and a bundle that still carries release-key.der is an unknown entry
// (fail closed, recorded decision).
func TestInstallReleaseKeyFileDropped(t *testing.T) {
	t.Parallel()
	t.Run("release signed by a key not in the keyset", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.relSigner = newEC(t)
		w.build()
		var rej *trustdoc.Rejection
		if err := w.run(t); !errors.As(err, &rej) || rej.Code != trustdoc.CodeReleaseInvalid {
			t.Errorf("install = %v, want a trustdoc.Rejection with RELEASE_INVALID", err)
		}
	})
	t.Run("bundle still carries release-key.der", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		w.write(filepath.Join(bundleRel, "release-key.der"), spki(t, &w.relKey.PublicKey), 0o644)
		if err := w.run(t); !errors.Is(err, errUnsafe) {
			t.Errorf("install = %v, want errUnsafe (unknown entry)", err)
		}
	})
}

// FuzzInstallEnrollmentBundleField: one field of a valid enrollment
// bundle replaced (or, with an empty key, the whole file): install either
// succeeds, leaving a 64-byte binding, every unit and no bundle, or
// refuses with the tree unchanged.
func FuzzInstallEnrollmentBundleField(f *testing.F) {
	for _, s := range [][2]string{
		{"", "{}"}, {"", ""}, {"", `{"format_version":1`},
		{"token", `"` + "wdn" + "1_x\n" + `"`}, {"token", `"$(id)"`},
		{"server_id", `"../../etc/passwd"`}, {"server_id", `"00000000-0000-4000-8000-000000000000\n"`},
		{"expires_at", "-1"}, {"expires_at", "1e30"},
		{"manifest", `""`}, {"manifest", "null"},
		{"agent_endpoint", `"agent.lab.example.test:9443;id"`}, {"server_name", `"--config=/tmp/x"`},
		{"executor_binding_secret", `"AAAA"`}, {"kind", `"renew"`}, {"extra", `{"$where":"1"}`},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, key, value string) {
		w := newWorld(t).build()
		raw := []byte(value)
		if key != "" {
			m := maps.Clone(w.enroll)
			if json.Valid(raw) {
				m[key] = json.RawMessage(raw)
			} else {
				m[key] = value
			}
			b, err := json.Marshal(m)
			if err != nil {
				return
			}
			raw = b
		}
		w.write(enrollRel, raw, 0o600)
		pre := snapshot(t, w.root)
		var out bytes.Buffer
		err := install(w.env(), w.args(), &out, &out)
		w.assertNoSecret(t, out.String())
		if err != nil {
			assertUnchanged(t, pre, snapshot(t, w.root))
			return
		}
		if _, serr := os.Lstat(w.path(enrollRel)); !errors.Is(serr, fs.ErrNotExist) {
			t.Error("installed but the enrollment bundle is still there")
		}
		if b, rerr := os.ReadFile(w.path(bindingRel)); rerr != nil || len(b) != identity.ExecutorBindingFileSize {
			t.Errorf("installed without a 64-byte executor-binding: %v", rerr)
		}
		for _, u := range unitRels {
			if _, serr := os.Lstat(w.path(u)); serr != nil {
				t.Errorf("installed without unit %s", u)
			}
		}
	})
}

// Recorded decision (#108 1b-i): a distribution without /usr/local/libexec
// gets it created, root 0755, before the binaries; a libexec that is
// group- or other-writable refuses before anything is written.
func TestInstallLibexecAbsentOrUnsafe(t *testing.T) {
	t.Parallel()
	t.Run("absent", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		if err := os.Remove(w.path("usr/local/libexec")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := w.runB(t, w.env()); err != nil {
			t.Fatalf("install = %v", err)
		}
		fi, err := os.Lstat(w.path("usr/local/libexec"))
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
			t.Fatalf("usr/local/libexec = %v, %v; want a 0755 directory", fi, err)
		}
		if _, err := os.Stat(w.path("usr/local/libexec/warden/warden-agent")); err != nil {
			t.Errorf("agent binary: %v", err)
		}
	})
	t.Run("group-writable", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		if err := os.Chmod(w.path("usr/local/libexec"), 0o775); err != nil { // #nosec G302 -- the unsafe mode under test
			t.Fatal(err)
		}
		_, _, err := w.runB(t, w.env())
		if !errors.Is(err, errUnsafe) {
			t.Fatalf("install = %v, want errUnsafe", err)
		}
		if _, err := os.Lstat(w.path("usr/local/libexec/warden")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("usr/local/libexec/warden exists after the refusal: %v", err)
		}
	})
}
