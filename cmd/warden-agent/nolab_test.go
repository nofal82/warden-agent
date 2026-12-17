package main

// Decision 0013, "Sunset": the M1 lab trust path was deleted in M2
// (#108), and these tests prove it stays gone. Three proofs:
//   - repository: no directory is named lab, there is no symlink, and no
//     file names the marker path, its base name, its content or the lab
//     package path;
//   - static: with build tags ignored, no package reachable from any
//     command under cmd/ is a lab package, and no reachable source file
//     names the marker;
//   - binary: this test binary contains none of the lab strings. A test
//     binary's entry point is the generated test main, so the linker would
//     drop this package's main and everything only it reaches; the test
//     takes main's address (never calls it) to keep it linked, and checks
//     that internal/agent really is in the binary.
//
// TestLabScansCatchPlantedPath proves the two scans catch planted cases.
// The needles are stored reversed and reversed at run time, so neither
// this file nor the test binary carries them in plain form. No tool is
// run: go/build.ImportDir reads directories only.

import (
	"bufio"
	"bytes"
	"go/build"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

var (
	revMarkerPath    = "tsurt-bal/tnega-nedraw/cte/"
	revMarkerBase    = "tsurt-bal"
	revMarkerContent = "\n1m-tsurt-bal-nedraw"
	revLabPkg        = "tsurtbal/tnega/lanretni/"
)

func reversed(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

// repoRoot walks up from the test's directory to the directory of go.mod
// and returns it with the module path.
func repoRoot(t *testing.T) (string, string) {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod")) // #nosec G304 -- go.mod of the test's own module, found from the working directory
		if err == nil {
			sc := bufio.NewScanner(bytes.NewReader(data))
			for sc.Scan() {
				if mod, ok := strings.CutPrefix(strings.TrimSpace(sc.Text()), "module "); ok {
					return dir, strings.TrimSpace(mod)
				}
			}
			t.Fatalf("no module line in %s/go.mod", dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// skipDir reports the directories the repository walk leaves out: git
// metadata, local Claude files and worktrees, and the build output and
// secret directories of .gitignore.
func skipDir(rel string) bool {
	switch rel {
	case ".git", ".claude", "bin", "dist", "vendor", "secrets":
		return true
	}
	return false
}

// skipFile reports ignored build output (.gitignore) and files that may
// hold secrets, which this test never reads.
func skipFile(name string) bool {
	for _, suf := range []string{".out", ".test", ".html", ".pem", ".key", ".p12", ".pfx"} {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	return name == ".env" || strings.HasPrefix(name, ".env.") || strings.HasPrefix(name, "id_rsa") || strings.HasPrefix(name, "id_ed25519")
}

// markerNeedles are the source strings that name the marker: its path, its
// base name (a path built with path.Join) and its content.
func markerNeedles() [][]byte {
	return [][]byte{[]byte(reversed(revMarkerPath)), []byte(reversed(revMarkerBase)), []byte(reversed(revMarkerContent))}
}

// scanTree walks root through an os.Root, so a symlink cannot lead the
// reads outside it, and returns one problem per lab directory, per file
// naming a lab string and per symlink (never followed, so reported rather
// than skipped). It also returns the number of files read.
func scanTree(t *testing.T, root, mod string) ([]string, int) {
	t.Helper()
	needles := append(markerNeedles(), []byte(mod+reversed(revLabPkg)))
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}()
	repo := r.FS()
	var problems []string
	files := 0
	err = fs.WalkDir(repo, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if skipDir(p) {
				return filepath.SkipDir
			}
			if strings.Contains(strings.ToLower(d.Name()), "lab") {
				problems = append(problems, "lab directory "+p)
			}
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			problems = append(problems, "symlink "+p+" (not followed)")
			return nil
		case !d.Type().IsRegular() || skipFile(d.Name()):
			return nil
		}
		src, err := fs.ReadFile(repo, p)
		if err != nil {
			return err
		}
		files++
		for _, n := range needles {
			if bytes.Contains(src, n) {
				problems = append(problems, p+" names a lab string")
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return problems, files
}

// scanImports walks the imports of every command under root/cmd, with
// build constraints off (UseAllFiles), so a file behind a build tag is
// read and followed too. It returns one problem per lab package reached
// and per source file naming the marker, and the set of packages seen.
func scanImports(t *testing.T, root, mod string) ([]string, map[string]bool) {
	t.Helper()
	ctx := build.Default
	ctx.UseAllFiles = true
	needles := markerNeedles()
	var problems []string
	seen := map[string]bool{}
	var visit func(rel string)
	visit = func(rel string) {
		if seen[rel] {
			return
		}
		seen[rel] = true
		if strings.Contains(strings.ToLower(rel), "lab") {
			problems = append(problems, "a command reaches lab package "+mod+"/"+rel)
		}
		dir := filepath.Join(root, filepath.FromSlash(rel))
		pkg, err := ctx.ImportDir(dir, 0)
		if err != nil {
			t.Fatalf("ImportDir(%s): %v", rel, err)
		}
		for _, name := range slices.Concat(pkg.GoFiles, pkg.CgoFiles) {
			src, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- source file of a package under the scanned root
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range needles {
				if bytes.Contains(src, n) {
					problems = append(problems, rel+"/"+name+" names the lab marker")
					break
				}
			}
		}
		for _, imp := range pkg.Imports {
			if r, ok := strings.CutPrefix(imp, mod+"/"); ok {
				visit(r)
			}
		}
	}
	cmds, err := os.ReadDir(filepath.Join(root, "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmds {
		if c.IsDir() {
			visit("cmd/" + c.Name())
		}
	}
	return problems, seen
}

func TestRepositoryHasNoLabPath(t *testing.T) {
	t.Parallel()
	root, mod := repoRoot(t)
	problems, files := scanTree(t, root, mod)
	for _, p := range problems {
		t.Error(p)
	}
	// The walk must actually read the repository, or it proves nothing.
	if files < 100 {
		t.Fatalf("walk read only %d files", files)
	}
}

func TestNoLabPackageReachable(t *testing.T) {
	t.Parallel()
	root, mod := repoRoot(t)
	problems, seen := scanImports(t, root, mod)
	for _, p := range problems {
		t.Error(p)
	}
	if !seen["cmd/warden-admin"] || !seen["cmd/warden-executor"] || !seen["cmd/warden-agent"] {
		t.Fatalf("walk did not start from every command: %v", seen)
	}
	// The walk must actually follow imports, or it proves nothing.
	if !seen["internal/agent"] || !seen["internal/identity"] {
		t.Fatalf("walk did not reach internal/agent and internal/identity: %v", seen)
	}
}

// TestLabScansCatchPlantedPath runs both scans on a temporary module that
// plants what the sunset forbids: a lab directory, a symlink, the marker
// base name built with path.Join, and a lab-free-named package reached
// only through a file behind a build tag. Every plant must be reported.
func TestLabScansCatchPlantedPath(t *testing.T) {
	t.Parallel()
	const mod = "example.test/planted"
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := reversed(revMarkerBase)
	write("go.mod", "module "+mod+"\n")
	write("cmd/app/main.go", "package main\n\nfunc main() {}\n")
	write("cmd/app/tagged.go", "//go:build somelab\n\npackage main\n\nimport _ \""+mod+"/internal/quiet\"\n")
	write("internal/quiet/quiet.go", "package quiet\n\nimport \"path\"\n\nvar P = path.Join(\"/etc/warden-agent\", \""+base+"\")\n")
	write("internal/oldlab/doc.go", "package oldlab\n")
	if err := os.Symlink("/", filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	tree, _ := scanTree(t, root, mod)
	imports, _ := scanImports(t, root, mod)
	all := strings.Join(slices.Concat(tree, imports), "\n")
	for _, want := range []string{
		"lab directory internal/oldlab",
		"symlink escape",
		"internal/quiet/quiet.go names a lab string",
		"internal/quiet/quiet.go names the lab marker",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("scans missed %q; reported:\n%s", want, all)
		}
	}
}

func TestBinaryHasNoLabPath(t *testing.T) {
	t.Parallel()
	_, mod := repoRoot(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(exe) // #nosec G304 -- the running test binary itself
	if err != nil {
		t.Fatal(err)
	}
	// Keep main and its whole import graph in this binary.
	if reflect.ValueOf(main).Pointer() == 0 {
		t.Fatal("main has no address")
	}
	if !bytes.Contains(bin, []byte(mod+"/internal/agent.")) {
		t.Fatal("binary does not link internal/agent: the scan would prove nothing")
	}
	for name, n := range map[string]string{
		"marker path":    reversed(revMarkerPath),
		"marker content": reversed(revMarkerContent),
		"lab package":    mod + reversed(revLabPkg),
	} {
		if bytes.Contains(bin, []byte(n)) {
			t.Errorf("default agent binary contains the %s", name)
		}
	}
}
