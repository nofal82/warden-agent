package main

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// plant builds a throwaway repository: the base primitives package and
// policy, plus each extra testdata source at the path its header names.
// Sources are kept as .src so no rule or Go tool reads them as code.
func plant(t *testing.T, extra ...string) string {
	t.Helper()
	root := t.TempDir()
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	write := func(rel string, data []byte) {
		if err := r.MkdirAll(path.Dir(rel), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := r.WriteFile(rel, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pol, err := os.ReadFile(filepath.Join("testdata", "base", "policy.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(".claude/hooks/policy.json", pol)
	for _, src := range append([]string{filepath.Join("testdata", "base", "binary.src")}, extra...) {
		data, err := os.ReadFile(filepath.Clean(src))
		if err != nil {
			t.Fatal(err)
		}
		write(header(t, string(data), "path"), data)
	}
	return root
}

func header(t *testing.T, src, key string) string {
	t.Helper()
	for _, line := range strings.Split(src, "\n") {
		if v, ok := strings.CutPrefix(line, "// "+key+": "); ok {
			return v
		}
	}
	t.Fatalf("no %q header", key)
	return ""
}

func TestRepositoryPasses(t *testing.T) {
	problems, err := run(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("main has violations: %v", problems)
	}
}

func TestBasePasses(t *testing.T) {
	problems, err := run(plant(t))
	if err != nil || len(problems) != 0 {
		t.Fatalf("base: %v, %v", problems, err)
	}
}

func TestGoodCasesPass(t *testing.T) {
	cases, err := filepath.Glob(filepath.Join("testdata", "good", "*.src"))
	if err != nil || len(cases) == 0 {
		t.Fatalf("no good cases: %v", err)
	}
	for _, c := range cases {
		t.Run(filepath.Base(c), func(t *testing.T) {
			problems, err := run(plant(t, c))
			if err != nil || len(problems) != 0 {
				t.Fatalf("%v, %v", problems, err)
			}
		})
	}
}

func TestPlantedBadCasesFail(t *testing.T) {
	cases, err := filepath.Glob(filepath.Join("testdata", "bad", "*.src"))
	if err != nil || len(cases) < 20 {
		t.Fatalf("expected at least 20 bad cases, got %d: %v", len(cases), err)
	}
	for _, c := range cases {
		t.Run(filepath.Base(c), func(t *testing.T) {
			data, err := os.ReadFile(filepath.Clean(c))
			if err != nil {
				t.Fatal(err)
			}
			want := header(t, string(data), "want")
			problems, err := run(plant(t, c))
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range problems {
				if strings.Contains(p, want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %v", want, problems)
		})
	}
}

func TestPolicyWithoutProgramsFails(t *testing.T) {
	root := plant(t)
	p := filepath.Join(root, ".claude", "hooks", "policy.json")
	if err := os.WriteFile(p, []byte(`{"exec_allowed_paths": []}`), 0o600); err != nil {
		t.Fatal(err)
	}
	problems, err := run(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), "exec_programs is empty") {
		t.Fatalf("got %v", problems)
	}
}
