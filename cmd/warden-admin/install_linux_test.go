package main

// Failure and attack tests for install phase A (issue #108 part 1a;
// agent-packaging R18–R21a, R29, R30, §4.6, §5.1 phase A, AC1, AC2a,
// AC12, AC13, AC13a, AC19, AC24; agent-identity R10a, R10b). Every
// refusal asserts that the temporary root's whole tree (paths, types,
// modes, owners, link counts, sizes, mtimes, contents) is unchanged
// afterwards. Since 1b-i the unmodified world installs (phase B), so the
// control runs succeed; phase B itself is tested in phaseb_linux_test.go.
// release-key.der is gone (Go reviewer ruling, round 6, 2026-12-09: R21
// step 4 folded into step 5).

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/trustdoc"
)

type variant struct {
	name  string
	setup func(*world) // before build
	after func(*world) // after build, on disk
}

// runVariants runs the unmodified world first, which must install, so
// each refusal below is the variant's own.
func runVariants(t *testing.T, vs []variant, want ...error) {
	t.Helper()
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		if _, _, err := w.runB(t, w.env()); err != nil {
			t.Fatalf("control: install(unmodified) = %v, want nil", err)
		}
	})
	for _, v := range vs {
		t.Run(v.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if v.setup != nil {
				v.setup(w)
			}
			w.build()
			if v.after != nil {
				v.after(w)
			}
			err := w.run(t)
			for _, e := range want {
				if errors.Is(err, e) {
					return
				}
			}
			t.Fatalf("install = %v, want one of %v", err, want)
		})
	}
}

func flipFirst(b []byte) []byte { b[0] ^= 0x01; return b }

// Case 23 (all-valid inputs): every phase A building block passes with
// each minimum equal to its document's sequence (equal passes), and the
// R30 prerequisites alone are not R19 markers. The install itself is
// TestInstallWritesPhaseB; these run first because install unlinks the
// enrollment bundle.
func TestInstallAllValidPhaseABlocks(t *testing.T) {
	t.Parallel()
	w := newWorld(t).build()
	e := w.env()

	// The fixture itself is valid under the real verifiers, so a failure
	// below is the installer's, not the fixture's.
	rootPub := w.rootKey.Public()
	ks, err := trustdoc.VerifyKeyset(w.files[fileKeyset], rootPub.(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("fixture keyset refused by trustdoc: %v", err)
	}
	if _, err := trustdoc.VerifyCatalog(w.files[fileCatalog], ks); err != nil {
		t.Fatalf("fixture catalog refused by trustdoc: %v", err)
	}

	a, err := parseInstallArgs(w.args())
	if err != nil {
		t.Fatalf("parseInstallArgs = %v", err)
	}
	eb, err := readEnrollmentBundle(e, enrollPath, testState(t))
	if err != nil {
		t.Fatalf("readEnrollmentBundle = %v", err)
	}
	onDisk, err := os.ReadFile(w.path(enrollRel)) // #nosec G304 -- the test's own temporary root
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(eb, onDisk) {
		t.Error("readEnrollmentBundle bytes differ from the file")
	}
	bf, err := readInstallBundle(e, bundlePath)
	if err != nil {
		t.Fatalf("readInstallBundle = %v", err)
	}
	if !bytes.Equal(bf.RootKey, w.files[fileRootKey]) || !bytes.Equal(bf.Keyset, w.files[fileKeyset]) ||
		!bytes.Equal(bf.Catalog, w.files[fileCatalog]) || !bytes.Equal(bf.Release, w.files[fileRelease]) ||
		len(bf.Binaries) != 3 {
		t.Error("readInstallBundle bytes differ from the bundle")
	}
	for _, n := range binaryNames(testArch) {
		if !bytes.Equal(bf.Binaries[n], w.files[n]) {
			t.Errorf("binary %s differs", n)
		}
	}
	vt, err := verifyTrust(bf, a, w.cpDER, testArch, testNow)
	if err != nil {
		t.Fatalf("verifyTrust = %v", err)
	}
	if vt.Keyset.Sequence() != keysetSeq || vt.Catalog.Sequence() != catalogSeq || vt.Release.Sequence() != releaseSeq {
		t.Error("verifyTrust returned other documents than the bundle's")
	}
	s, err := checkedState(t, e, w.acct(0))
	if err != nil {
		t.Errorf("checkAgentState(valid) = %v", err)
	}
	if err := checkNoPreviousInstall(s); err != nil {
		t.Errorf("R30 prerequisites alone count as a previous installation: %v", err)
	}
}

// Cases 24–30: R21 steps 1–6 (AC13, AC19, AC24; agent-identity R10a,
// R10b). One row per step; each variant breaks exactly one input.
func TestInstallRefusesBadTrust(t *testing.T) {
	t.Parallel()
	t.Run("step 1 root key", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "fingerprint of another key", setup: func(w *world) {
				w.flags[argFP] = strings.Repeat("0", 63) + "1"
			}},
			{name: "bundle root key and keyset both swapped to an attacker's", setup: func(w *world) {
				w.rootKey = newEd(w.t) // fingerprint argument still names the real key
				w.ksSigner = w.rootKey
			}},
			{name: "root-key.pub with CRLF", setup: func(w *world) {
				w.fileMut[fileRootKey] = func(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n")) }
			}},
		}, errRootKey)
	})
	t.Run("step 2 keyset", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "sequence below --min-keyset-sequence", setup: func(w *world) { w.flags[argMinKS] = strconv.Itoa(keysetSeq + 1) }},
			{name: "one body byte flipped", setup: func(w *world) {
				w.fileMut[fileKeyset] = tamperSignedDoc(w.t, func(d *wardenv1.SignedDocument) { d.Body[len(d.Body)/2] ^= 0x01 })
			}},
			{name: "one signature byte flipped", setup: func(w *world) {
				w.fileMut[fileKeyset] = tamperSignedDoc(w.t, func(d *wardenv1.SignedDocument) { d.Signature[0] ^= 0x01 })
			}},
			{name: "signed by another root", setup: func(w *world) { w.ksSigner = newEd(w.t) }},
			{name: "signed by another root, claiming the real key_id", setup: func(w *world) {
				w.ksSigner = newEd(w.t)
				realID := sum(spki(w.t, w.rootKey.Public()))
				w.fileMut[fileKeyset] = tamperSignedDoc(w.t, func(d *wardenv1.SignedDocument) { d.KeyId = realID })
			}},
		}, errKeyset)
	})
	t.Run("step 3 controlplane_ca", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "enrollment CA not in the keyset", setup: func(w *world) { w.enrollCA = newCADER(w.t, "Fake Relay CA") }},
			{name: "keyset entry expired at now", setup: func(w *world) { w.ks.ControlplaneCas[0].NotAfter = testNow.Unix() - 1 }},
			{name: "keyset entry not yet valid at now", setup: func(w *world) {
				w.ks.ControlplaneCas[0].NotBefore, w.ks.ControlplaneCas[0].NotAfter = testNow.Unix()+1, testNow.Unix()+1000
			}},
		}, errControlPlane)
	})
	t.Run("step 5 catalog", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "below --min-catalog-sequence", setup: func(w *world) { w.flags[argMinCat] = strconv.Itoa(catalogSeq + 1) }},
			{name: "signed by a key not in the keyset", setup: func(w *world) { w.catSigner = newEC(w.t) }},
		}, errCatalog)
	})
	t.Run("step 5 release", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "below --min-release-sequence", setup: func(w *world) { w.flags[argMinRel] = strconv.Itoa(releaseSeq + 1) }},
			{name: "signed by a key not in the keyset", setup: func(w *world) { w.relSigner = newEC(w.t) }},
		}, errRelease)
	})
	t.Run("step 6 binaries", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "agent hash mismatch", setup: func(w *world) { w.fileMut["warden-agent-"+testArch] = flipFirst }},
			{name: "executor size mismatch", setup: func(w *world) {
				w.relMut = func(r *wardenv1.ReleaseBody) { r.Artifacts[1].Size++ }
			}},
			{name: "AC24 warden-admin one bit flipped", setup: func(w *world) { w.fileMut["warden-admin-"+testArch] = flipFirst }},
			{name: "release has no ADMIN_TOOL entry", setup: func(w *world) {
				w.relMut = func(r *wardenv1.ReleaseBody) { r.Artifacts = r.Artifacts[:2] }
			}},
		}, errBinary)
	})
}

// Cases 31–35: §4.6 and R21a input file rules (AC13a).
func TestInstallRefusesUnsafeInputs(t *testing.T) {
	t.Parallel()
	mv := func(w *world, from, to string) {
		if err := os.Rename(w.path(from), w.path(to)); err != nil {
			w.t.Fatal(err)
		}
	}
	ln := func(w *world, target, at string) {
		if err := os.Symlink(target, w.path(at)); err != nil {
			w.t.Fatal(err)
		}
	}
	hard := func(w *world, from, to string) {
		if err := os.Link(w.path(from), w.path(to)); err != nil {
			w.t.Fatal(err)
		}
	}
	grow := func(rel string, n int64) func(*world) {
		return func(w *world) {
			if err := os.Truncate(w.path(rel), n); err != nil { // sparse beyond the old end
				w.t.Fatal(err)
			}
		}
	}
	bin := func(n string) string { return filepath.Join(bundleRel, n) }

	// `..` and relative paths: refused as an argument or as an unsafe path.
	t.Run("dot-dot and relative paths", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "enrollment /root/../root/...", setup: func(w *world) { w.flags[argEnroll] = "/root/../root/warden-enroll.json" }},
			{name: "bundle .../install-bundle/../install-bundle", setup: func(w *world) { w.flags[argBundle] = bundlePath + "/../install-bundle" }},
			{name: "enrollment /../root/...", setup: func(w *world) { w.flags[argEnroll] = "/.." + enrollPath }},
			{name: "relative enrollment path", setup: func(w *world) { w.flags[argEnroll] = enrollRel }},
			{name: "relative bundle path", setup: func(w *world) { w.flags[argBundle] = "./" + bundleRel }},
		}, errArgs, errUnsafe)
	})
	t.Run("symlinks", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "enrollment bundle file is a symlink", after: func(w *world) {
				mv(w, enrollRel, "root/enroll-real.json")
				ln(w, "enroll-real.json", enrollRel)
			}},
			{name: "install bundle directory is a symlink", after: func(w *world) {
				mv(w, bundleRel, "root/bundle-real")
				ln(w, "bundle-real", bundleRel)
			}},
			{name: "parent directory is a symlink", after: func(w *world) {
				w.mkdir("opt", 0o755)
				mv(w, "root", "opt/real")
				w.mkdir("root", 0o700)
				ln(w, "real", "opt/link")
				w.flags[argEnroll] = "/opt/link/warden-enroll.json"
				w.flags[argBundle] = "/opt/link/install-bundle"
			}},
			{name: "symlinked entry inside the install bundle", after: func(w *world) {
				mv(w, bin(fileCatalog), "root/catalog-real.signed")
				ln(w, "../catalog-real.signed", bin(fileCatalog))
			}},
			{name: "symlinked binary pointing at /etc/shadow", after: func(w *world) {
				if err := os.Remove(w.path(bin("warden-executor-" + testArch))); err != nil {
					w.t.Fatal(err)
				}
				ln(w, "../../etc/shadow", bin("warden-executor-"+testArch))
			}},
		}, errUnsafe)
	})
	t.Run("hard links", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "enrollment bundle with two links", after: func(w *world) { hard(w, enrollRel, "root/enroll-copy.json") }},
			{name: "bundle binary with two links", after: func(w *world) { hard(w, bin("warden-executor-"+testArch), "root/exec-copy") }},
			{name: "release.signed with two links", after: func(w *world) { hard(w, bin(fileRelease), "root/release-copy") }},
		}, errUnsafe)
	})
	t.Run("oversize at each cap", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "enrollment bundle 64 KiB + 1", after: grow(enrollRel, 64<<10+1)},
			{name: "keyset MAX_KEYSET_BYTES + 1", after: grow(bin(fileKeyset), trustdoc.MaxKeysetBytes+1)},
			{name: "catalog MAX_CATALOG_BYTES + 1", after: grow(bin(fileCatalog), trustdoc.MaxCatalogBytes+1)},
			{name: "release MAX_RELEASE_BYTES + 1", after: grow(bin(fileRelease), trustdoc.MaxReleaseBytes+1)},
			{name: "agent binary 64 MiB + 1 (sparse)", after: grow(bin("warden-agent-"+testArch), 64<<20+1)},
			{name: "admin binary 64 MiB + 1 (sparse)", after: grow(bin("warden-admin-"+testArch), 64<<20+1)},
		}, errUnsafe)
	})
	t.Run("unknown entry in the bundle directory", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "README", after: func(w *world) { w.write(bin("README"), []byte("x"), 0o644) }},
			{name: "binary of the other arch", after: func(w *world) { w.write(bin("warden-agent-arm64"), w.bins["warden-agent-"+testArch], 0o755) }},
			{name: "dbhelper not in the M2 layout", after: func(w *world) { w.write(bin("warden-dbhelper-"+testArch), []byte("x"), 0o755) }},
			{name: "subdirectory", after: func(w *world) { w.mkdir(bin("extra"), 0o700) }},
			{name: "temp file beside keyset", after: func(w *world) { w.write(bin(fileKeyset+".tmp"), w.files[fileKeyset], 0o644) }},
		}, errUnsafe)
	})
}

// Case 36: R19, AC12. Each marker on its own makes install refuse. The
// queue marker is also an R29 failure, which §5.1 checks first.
func TestInstallRefusesPreviousInstall(t *testing.T) {
	t.Parallel()
	markers := []struct {
		rel string
		dir bool
	}{
		{"etc/warden-executor", true},
		{"var/lib/warden-executor", true},
		{"etc/warden-agent", true},
		{"var/lib/warden-agent/identity", true},
		{"var/lib/warden-agent/outbox/queue", true},
		{"usr/local/libexec/warden/warden-agent", false},
		{"usr/local/libexec/warden/warden-executor", false},
		{"usr/local/sbin/warden-admin", false},
		{"etc/systemd/system/warden-agent.service", false},
		{"etc/systemd/system/warden-executor.service", false},
		{`etc/systemd/system/var-lib-warden\x2dagent-outbox.mount`, false},
	}
	for _, m := range markers {
		t.Run(m.rel, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t).build()
			if m.dir {
				w.mkdir(m.rel, 0o700)
			} else {
				w.mkdir(filepath.Dir(m.rel), 0o755)
				w.write(m.rel, []byte("x"), 0o644)
			}
			// The queue marker is refused by R29 (step 5) too, after every
			// descriptor R19 uses is open.
			s, err := checkedState(t, w.env(), w.acct(0))
			if err != nil && !errors.Is(err, errOutbox) {
				t.Fatalf("checkAgentState = %v", err)
			}
			if err := checkNoPreviousInstall(s); !errors.Is(err, errPrevious) {
				t.Errorf("checkNoPreviousInstall = %v, want errPrevious", err)
			}
			want := errPrevious
			if strings.HasSuffix(m.rel, "/queue") {
				want = errOutbox
			}
			if err := w.run(t); !errors.Is(err, want) {
				t.Errorf("install = %v, want %v", err, want)
			}
		})
	}
	t.Run("dangling symlink marker", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		if err := os.Symlink("nowhere", w.path("etc/warden-agent")); err != nil {
			t.Fatal(err)
		}
		if err := w.run(t); !errors.Is(err, errPrevious) {
			t.Errorf("install = %v, want errPrevious", err)
		}
	})
}

// Cases 37–38: R29 and R30 (AC19).
func TestInstallRefusesOutboxAndStateDir(t *testing.T) {
	t.Parallel()
	t.Run("outbox filesystem", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "not a separate filesystem", setup: func(w *world) { w.outbox.separate = false }},
			{name: "96 MiB + 1", setup: func(w *world) { w.outbox.totalBytes = outboxLimit + 1 }},
			{name: "200 MiB", setup: func(w *world) { w.outbox.totalBytes = 200 << 20 }},
			{name: "queue entry present (file)", after: func(w *world) {
				w.write("var/lib/warden-agent/outbox/queue", []byte("x"), 0o600)
			}},
		}, errOutbox)
	})
	t.Run("/var/lib/warden-agent owner or mode", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "mode 0755", after: func(w *world) {
				// #nosec G302 -- the wrong mode is the attack under test
				if err := os.Chmod(w.path("var/lib/warden-agent"), 0o755); err != nil {
					w.t.Fatal(err)
				}
			}},
			{name: "mode 0770", after: func(w *world) {
				// #nosec G302 -- the wrong mode is the attack under test
				if err := os.Chmod(w.path("var/lib/warden-agent"), 0o770); err != nil {
					w.t.Fatal(err)
				}
			}},
			{name: "owned by another uid than warden-agent", setup: func(w *world) {
				w.agentUID++ // the directory stays owned by the test uid
				w.setAccounts()
			}},
			{name: "is a symlink", after: func(w *world) {
				if err := os.Rename(w.path("var/lib/warden-agent"), w.path("var/lib/wa-real")); err != nil {
					w.t.Fatal(err)
				}
				if err := os.Symlink("wa-real", w.path("var/lib/warden-agent")); err != nil {
					w.t.Fatal(err)
				}
			}},
		}, errOutbox, errUnsafe)
	})
	t.Run("checkAgentState with another agent uid", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		if _, err := checkedState(t, w.env(), w.acct(0)); err != nil {
			t.Fatalf("control: checkAgentState(valid) = %v", err)
		}
		_, err := checkedState(t, w.env(), w.acct(1))
		if !errors.Is(err, errOutbox) {
			t.Errorf("checkAgentState = %v, want errOutbox", err)
		}
	})
}

// Case 39 (R18, AC2a): a non-zero uid refuses before any input is read.
// The arguments point at files that do not exist and every env hook fails
// the test if called, so a refusal that reads first is a different one.
func TestRunMainRefusesNonRootFirst(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	f := validFlags()
	f[argEnroll], f[argBundle] = "/nonexistent/warden-enroll.json", "/nonexistent/install-bundle"
	args := append([]string{"install"}, argv(f)...)
	e := env{
		root:    root,
		rootUID: os.Getuid(),
		now:     func() time.Time { t.Error("now called before the uid check"); return testNow },
		arch:    testArch,
		outboxFS: func(int, int) (outboxFS, error) {
			t.Error("outboxFS called before the uid check")
			return outboxFS{}, nil
		},
		homeWritable: func(string, uint32, []uint32) (bool, error) { t.Error("homeWritable called"); return false, nil },
	}
	before := snapshot(t, root)
	var out, errOut bytes.Buffer
	code := runMain(1000, e, args, &out, &errOut)
	assertUnchanged(t, before, snapshot(t, root))
	if code == 0 {
		t.Fatal("runMain(uid 1000) exited 0")
	}
	msg := errOut.String()
	if msg == "" {
		t.Fatal("runMain(uid 1000) refused without naming the failed check")
	}
	for _, other := range []error{errArgs, errUnsafe, errRootKey, errKeyset, errAccounts, errOutbox, errPrevious, errWrite} {
		if strings.Contains(msg, other.Error()) {
			t.Errorf("uid refusal reported as %q", other)
		}
	}
	// Contrast: as uid 0 the same arguments get past the uid check and
	// fail on the missing input, with a different message.
	var errOut0 bytes.Buffer
	e.now = func() time.Time { return testNow }
	e.outboxFS = func(int, int) (outboxFS, error) { return outboxFS{}, nil }
	e.homeWritable = notWritable
	if runMain(0, e, args, &out, &errOut0) == 0 || errOut0.String() == msg {
		t.Error("uid 0 and uid 1000 give the same result: the refusal is not the uid check")
	}
}

// Case 40 (§5.1 order): trust (step 3) is checked and reported before
// accounts (step 4), the outbox (step 5) and markers (step 6).
func TestInstallReportsTrustBeforeLaterSteps(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.flags[argFP] = strings.Repeat("f", 64)                                        // step 3 fails
	w.passwd[2] = strings.Replace(w.passwd[2], "/usr/sbin/nologin", "/bin/bash", 1) // step 4 fails
	w.outbox.separate = false                                                       // step 5 fails
	w.build()
	w.mkdir("etc/warden-executor", 0o700) // step 6 fails
	err := w.run(t)
	if !errors.Is(err, errRootKey) {
		t.Fatalf("install = %v, want errRootKey (trust first)", err)
	}
	for _, later := range []error{errAccounts, errOutbox, errPrevious} {
		if errors.Is(err, later) {
			t.Errorf("trust refusal also reports %v", later)
		}
	}
}

// R22 (Go reviewer round 7 item 37; issue #132; AC14): an enrollment
// bundle that carries no manifest is refused in phase A, before any
// write, with an unchanged tree (runVariants asserts it through w.run).
// The parser keeps the manifest optional; the installer requires it.
func TestInstallRefusesBundleWithoutManifest(t *testing.T) {
	t.Parallel()
	t.Run("manifest absent", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "manifest key deleted", setup: func(w *world) { delete(w.enroll, "manifest") }},
			{name: "manifest key deleted, every other input valid", setup: func(w *world) {
				delete(w.enroll, "manifest")
				// The rest of the bundle is untouched, so only R22 can refuse.
				if _, ok := w.enroll["token"]; !ok {
					w.t.Fatal("fixture lost its token")
				}
			}},
		}, errNoManifest)
	})
	// A misspelled key is not a manifest: either the strict decoder's
	// unknown-field refusal or R22's, never an install.
	t.Run("manifest under another key", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "Manifest (capitalised)", setup: func(w *world) {
				w.enroll["Manifest"] = w.enroll["manifest"]
				delete(w.enroll, "manifest")
			}},
			{name: "manifests (plural)", setup: func(w *world) {
				w.enroll["manifests"] = w.enroll["manifest"]
				delete(w.enroll, "manifest")
			}},
		}, errNoManifest, identity.ErrEnrollBundle)
	})
	// Present but invalid: still refused at decode (step 2), unchanged tree.
	t.Run("manifest present but invalid", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "empty string", setup: func(w *world) { w.enroll["manifest"] = "" }},
			{name: "JSON null", setup: func(w *world) { w.enroll["manifest"] = nil }},
			{name: "a number", setup: func(w *world) { w.enroll["manifest"] = 1 }},
			{name: "an object (operator injection)", setup: func(w *world) {
				w.enroll["manifest"] = map[string]any{"$ne": ""}
			}},
			{name: "not base64", setup: func(w *world) { w.enroll["manifest"] = "FAKE-SIGNED-MANIFEST-123!" }},
			{name: "unpadded base64", setup: func(w *world) {
				w.enroll["manifest"] = base64.RawStdEncoding.EncodeToString([]byte("FAKE-SIGNED-MANIFEST-12"))
			}},
			{name: "URL-safe alphabet", setup: func(w *world) {
				w.enroll["manifest"] = base64.URLEncoding.EncodeToString([]byte{0xfb, 0xff, 0xfe})
			}},
			{name: "non-canonical trailing bits", setup: func(w *world) { w.enroll["manifest"] = "QR==" }},
			{name: "embedded newline", setup: func(w *world) { w.enroll["manifest"] = "RkFL\nRS0x" }},
			{name: "32 KiB + 1 decoded", setup: func(w *world) {
				w.enroll["manifest"] = base64.StdEncoding.EncodeToString(make([]byte, 32<<10+1))
			}},
		}, identity.ErrEnrollBundle)
	})
}

// R22 is step 2 of §5.1: a bundle without a manifest is reported before
// trust (step 3), accounts (step 4), the outbox (step 5) and markers
// (step 6), each of which is broken here too.
func TestInstallReportsNoManifestBeforeLaterSteps(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	delete(w.enroll, "manifest")                                                    // step 2 fails (R22)
	w.flags[argFP] = strings.Repeat("f", 64)                                        // step 3 fails
	w.passwd[2] = strings.Replace(w.passwd[2], "/usr/sbin/nologin", "/bin/bash", 1) // step 4 fails
	w.outbox.separate = false                                                       // step 5 fails
	w.build()
	w.mkdir("etc/warden-executor", 0o700) // step 6 fails
	err := w.run(t)
	if !errors.Is(err, errNoManifest) {
		t.Fatalf("install = %v, want errNoManifest (step 2 before trust)", err)
	}
	for _, later := range []error{errRootKey, errKeyset, errControlPlane, errCatalog, errRelease, errBinary, errAccounts, errOutbox, errPrevious, errWrite} {
		if errors.Is(err, later) {
			t.Errorf("R22 refusal also reports %v", later)
		}
	}
}

// Boundary happy path: a manifest of 1 byte and of exactly 32 KiB decoded
// installs and is written byte for byte to bundle-manifest.
func TestInstallAcceptsManifestAtBounds(t *testing.T) {
	t.Parallel()
	for _, n := range []int{1, 32 << 10} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			man := bytes.Repeat([]byte{'M'}, n)
			w.enroll["manifest"] = base64.StdEncoding.EncodeToString(man)
			w.build()
			if _, _, err := w.runB(t, w.env()); err != nil {
				t.Fatalf("install(manifest %d bytes) = %v, want nil", n, err)
			}
			got, err := os.ReadFile(w.path("etc/warden-agent/bundle-manifest")) // #nosec G304 -- the test's own temporary root
			if err != nil {
				t.Fatalf("bundle-manifest not written: %v", err)
			}
			if !bytes.Equal(got, man) {
				t.Errorf("bundle-manifest = %d bytes, want the %d manifest bytes", len(got), n)
			}
		})
	}
}
