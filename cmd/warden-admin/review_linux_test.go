package main

// Cases from the 1a-i spec-checker and security-reviewer runs (#108):
// input modes, special bits, a writable ancestor, a missing trust file,
// non-regular and hostile entry names, the R18 uid refusal, and a fuzz
// target for install-bundle reading and its size caps (AC13a).

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func chmod(rel string, m os.FileMode) func(*world) {
	return func(w *world) {
		if err := os.Chmod(w.path(rel), m); err != nil {
			w.t.Fatal(err)
		}
	}
}

func TestTrustRefusesReviewCases(t *testing.T) {
	t.Parallel()
	bin := func(n string) string { return filepath.Join(bundleRel, n) }
	t.Run("enrollment bundle mode not 0600 or 0400", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "0640", after: chmod(enrollRel, 0o640)},
			{name: "setuid 04600", after: chmod(enrollRel, os.ModeSetuid|0o600)},
		}, errUnsafe)
	})
	t.Run("special bits and writable ancestors", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "setuid bundle binary", after: chmod(bin("warden-agent-"+testArch), os.ModeSetuid|0o755)},
			{name: "sticky keyset", after: chmod(bin(fileKeyset), os.ModeSticky|0o644)},
			{name: "group-writable ancestor of both bundles", after: chmod("root", 0o770)},
			{name: "other-writable bundle directory", after: chmod(bundleRel, 0o703)},
		}, errUnsafe)
	})
	t.Run("non-regular entries", func(t *testing.T) {
		runVariants(t, []variant{
			{name: "FIFO in place of the catalog", after: func(w *world) {
				if err := os.Remove(w.path(bin(fileCatalog))); err != nil {
					w.t.Fatal(err)
				}
				if err := unix.Mkfifo(w.path(bin(fileCatalog)), 0o600); err != nil {
					w.t.Fatal(err)
				}
			}},
		}, errUnsafe)
	})
	missing := func(name string) func(*world) {
		return func(w *world) {
			if err := os.Remove(w.path(bin(name))); err != nil {
				w.t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name string
		want error
	}{
		{fileRootKey, errRootKey}, {fileKeyset, errKeyset}, {fileReleaseKey, errReleaseKey},
		{fileCatalog, errCatalog}, {fileRelease, errRelease}, {"warden-admin-" + testArch, errBinary},
	} {
		t.Run("missing "+c.name, func(t *testing.T) {
			runVariants(t, []variant{{name: c.name, after: missing(c.name)}}, c.want)
		})
	}
}

// Modes 0000 and 0200 are checked on readEnrollmentBundle directly: the
// tree snapshot of runTrust cannot read such a file as a non-root user.
func TestEnrollmentBundleUnreadableModes(t *testing.T) {
	t.Parallel()
	for _, m := range []os.FileMode{0, 0o200} {
		w := newWorld(t).build()
		chmod(enrollRel, m)(w)
		if _, err := readEnrollmentBundle(w.env(), enrollPath); !errors.Is(err, errUnsafe) {
			t.Errorf("mode %04o: readEnrollmentBundle = %v, want errUnsafe", m, err)
		}
	}
}

// An entry name from the unverified bundle never reaches the terminal raw.
func TestTrustQuotesHostileEntryName(t *testing.T) {
	t.Parallel()
	w := newWorld(t).build()
	evil := "x\x1b[2J\x1b]0;owned\x07\nOK installed"
	w.write(filepath.Join(bundleRel, evil), []byte("x"), 0o644)
	err := w.runTrust(t)
	if !errors.Is(err, errUnsafe) {
		t.Fatalf("trust chain = %v, want errUnsafe", err)
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07\n") {
		t.Errorf("error carries raw control characters: %q", err.Error())
	}
}

// R18, AC2a: a non-root uid refuses before any input is read.
func TestRunMainRefusesNonRoot(t *testing.T) {
	t.Parallel()
	args := []string{"install", "--enrollment-bundle", "/nonexistent/enroll.json"}
	var stderr bytes.Buffer
	if code := runMain(1000, args, &stderr); code != 1 || !strings.Contains(stderr.String(), "must run as root") {
		t.Fatalf("runMain(uid 1000) = %d, %q; want 1 and the root refusal", code, stderr.String())
	}
	stderr.Reset()
	if code := runMain(0, args, &stderr); code != 2 || strings.Contains(stderr.String(), "must run as root") {
		t.Fatalf("runMain(uid 0) = %d, %q; want 2 (not built yet), not the uid refusal", code, stderr.String())
	}
}

// FuzzReadInstallBundle (AC13a): readInstallBundle never panics, and what
// it returns is exactly the bytes on disk, each within its cap.
func FuzzReadInstallBundle(f *testing.F) {
	f.Add(uint8(0), []byte("x"), uint32(0))
	f.Add(uint8(1), []byte{}, uint32(4097))
	f.Add(uint8(5), []byte("binary"), uint32(64<<20+1))
	f.Add(uint8(7), []byte("README"), uint32(0))
	f.Fuzz(func(t *testing.T, which uint8, data []byte, grow uint32) {
		names := append([]string{fileRootKey, fileKeyset, fileCatalog, fileRelease, fileReleaseKey}, binaryNames(testArch)...)
		root := t.TempDir()
		dir := filepath.Join(root, "root", "install-bundle")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		target := "unknown-entry"
		if int(which) < len(names) {
			target = names[which]
		}
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		p := filepath.Join(dir, target)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if int64(grow) > int64(len(data)) {
			if err := os.Truncate(p, int64(grow)); err != nil {
				t.Fatal(err)
			}
		}
		e := env{root: root, rootUID: os.Getuid(), arch: testArch}
		bf, err := readInstallBundle(e, "/root/install-bundle")
		if err != nil {
			return
		}
		onDisk, err := os.ReadFile(p) // #nosec G304 -- the test's own temporary directory
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][]byte{fileRootKey: bf.RootKey, fileKeyset: bf.Keyset, fileCatalog: bf.Catalog,
			fileRelease: bf.Release, fileReleaseKey: bf.ReleaseKey}
		for k, v := range bf.Binaries {
			got[k] = v
		}
		if target == "unknown-entry" {
			t.Fatal("an unknown entry was accepted")
		}
		if !bytes.Equal(got[target], onDisk) {
			t.Fatalf("%s: returned bytes differ from the file", target)
		}
		if len(onDisk) > 64<<20 {
			t.Fatalf("%s: %d bytes accepted over every cap", target, len(onDisk))
		}
	})
}
