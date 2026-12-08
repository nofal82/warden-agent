package main

// Failure and attack tests for the trust chain of install phase A (issue
// #108 part 1a-i; agent-packaging R20, R21, R21a, §4.6, AC12, AC13,
// AC13a, AC19, AC24; agent-identity R10a, R10b). Every run asserts that
// the temporary root's whole tree (paths, types, modes, owners, link
// counts, sizes, mtimes, contents) is unchanged afterwards. These are the
// trust and input cases of 85d268d (written before the implementation)
// run through checkTrust; part 1a-ii runs them through install again.

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/trustdoc"
)

type variant struct {
	name  string
	setup func(*world) // before build
	after func(*world) // after build, on disk
}

// runVariants runs the unmodified world first, which must pass every
// trust check (nil), so each refusal below is the variant's own.
func runVariants(t *testing.T, vs []variant, want ...error) {
	t.Helper()
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t).build()
		if err := w.runTrust(t); err != nil {
			t.Fatalf("control: trust chain (unmodified) = %v, want nil", err)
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
			err := w.runTrust(t)
			for _, e := range want {
				if errors.Is(err, e) {
					return
				}
			}
			t.Fatalf("trust chain = %v, want one of %v", err, want)
		})
	}
}

func flipFirst(b []byte) []byte { b[0] ^= 0x01; return b }

// Case 23, trust part (all-valid run): the trust chain passes with each
// minimum equal to its document's sequence (equal passes) and writes
// nothing; the building blocks return exactly the bundle's bytes.
func TestTrustAllValidWritesNothing(t *testing.T) {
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

	if err := w.runTrust(t); err != nil {
		t.Fatalf("trust chain (all valid) = %v, want nil", err)
	}

	a, err := parseInstallArgs(w.args())
	if err != nil {
		t.Fatalf("parseInstallArgs = %v", err)
	}
	eb, err := readEnrollmentBundle(e, enrollPath)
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
		!bytes.Equal(bf.ReleaseKey, w.files[fileReleaseKey]) || len(bf.Binaries) != 3 {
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
}

// Cases 24–30: R21 steps 1–6 (AC13, AC19, AC24; agent-identity R10a,
// R10b). One row per step; each variant breaks exactly one input.
func TestTrustRefusesBadTrust(t *testing.T) {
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
	t.Run("step 4 release-key.der", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "another P-256 key", setup: func(w *world) { w.releaseKeyFile = spki(w.t, &newEC(w.t).PublicKey) }},
			{name: "keyset key with a trailing byte (non-canonical)", setup: func(w *world) {
				w.releaseKeyFile = append(bytes.Clone(w.releaseKeyFile), 0)
			}},
			{name: "the key's fingerprint instead of its DER", setup: func(w *world) { w.releaseKeyFile = sum(w.releaseKeyFile) }},
		}, errReleaseKey)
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
func TestTrustRefusesUnsafeInputs(t *testing.T) {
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
