package rootfile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// FuzzReadFilePath feeds arbitrary path strings to ReadFile. Top holds one
// valid file; a file with the same mode, owner and size sits outside Top with
// different content. ReadFile must never panic and must never return the
// outside content or accept a path that is not clean, absolute and inside Top.
func FuzzReadFilePath(f *testing.F) {
	base := f.TempDir()
	top := filepath.Join(base, "top")
	outsideDir := filepath.Join(base, "outside")
	for _, d := range []string{top, filepath.Join(top, "d"), outsideDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			f.Fatal(err)
		}
	}
	inside := bytes.Repeat([]byte{'i'}, 32)
	outside := bytes.Repeat([]byte{'o'}, 32)
	for path, data := range map[string][]byte{
		filepath.Join(top, "d", "f"):   inside,
		filepath.Join(outsideDir, "f"): outside,
	} {
		if err := os.WriteFile(path, data, 0o400); err != nil {
			f.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(outsideDir, "f"), filepath.Join(top, "d", "link")); err != nil {
		f.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(top, "ld")); err != nil {
		f.Fatal(err)
	}
	p := Policy{uid: ownUID(), top: top}

	seeds := []string{
		filepath.Join(top, "d", "f"),
		filepath.Join(top, "d", "link"),
		filepath.Join(top, "ld", "f"),
		top + "/../outside/f",
		top + "/d/../../outside/f",
		top + "//d/f",
		top + "/d/./f",
		top + "/d/f/",
		top + "/d/f\x00",
		top + "/d/..%2f..%2foutside/f",
		filepath.Join(outsideDir, "f"),
		"/etc/shadow",
		"d/f",
		"",
		".",
		"..",
		"/",
		top,
		top + "-x/f",
		top + "/d/f\u2215",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		got, err := p.ReadFile(path, 0o400, 32, 32)
		if err != nil {
			if got != nil {
				t.Fatalf("data returned with error for %q", path)
			}
			return
		}
		if bytes.Equal(got, outside) {
			t.Fatalf("escaped Top via %q", path)
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			t.Fatalf("accepted non-clean or relative path %q", path)
		}
		rel, rerr := filepath.Rel(top, path)
		if rerr != nil || rel == ".." || (len(rel) >= 3 && rel[:3] == "../") {
			t.Fatalf("accepted path outside Top: %q", path)
		}
		if !bytes.Equal(got, inside) {
			t.Fatalf("unexpected content for %q", path)
		}
	})
}
