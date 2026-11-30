//go:build wardentest

package ipcserver

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func sockStat(t *testing.T, path string) (fs.FileMode, uint32, uint32) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no Stat_t")
	}
	return st.Mode(), sys.Uid, sys.Gid
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

// R1, agent-packaging R13: owner, group, exact mode, and nothing else in
// the directory.
func TestListenFileResults(t *testing.T) {
	x := start(t, defaultCfg())
	for _, tc := range []struct {
		path string
		perm fs.FileMode
		gid  uint32
	}{
		{x.agentPath, 0o660, ownGID()},
		{x.rootPath, 0o600, ownGID()},
	} {
		mode, uid, gid := sockStat(t, tc.path)
		if mode.Type() != fs.ModeSocket {
			t.Fatalf("%s is %v, want a socket", tc.path, mode.Type())
		}
		if mode.Perm() != tc.perm || mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			t.Fatalf("%s mode %v, want %#o", tc.path, mode, tc.perm)
		}
		if uid != ownUID() || gid != tc.gid {
			t.Fatalf("%s owner %d:%d, want %d:%d", tc.path, uid, gid, ownUID(), tc.gid)
		}
	}
	if got := dirNames(t, x.dir); !slices.Equal(got, []string{"agent.sock", "root.sock"}) {
		t.Fatalf("socket directory holds %v, want only agent.sock and root.sock", got)
	}
	// Both are reachable pathname sockets.
	wantDispatched(t, exchange(t, x.agentPath, frame(tStatus, nil)), tStatus)
	wantDispatched(t, exchange(t, x.rootPath, frame(tStatus, nil)), tStatus)
}

func TestListenAgentDisabled(t *testing.T) {
	c := defaultCfg()
	c.agentEnabled = false
	x := start(t, c)
	if _, err := os.Lstat(x.agentPath); !os.IsNotExist(err) {
		t.Fatalf("agent.sock exists with the agent disabled: %v", err)
	}
	if got := dirNames(t, x.dir); !slices.Equal(got, []string{"root.sock"}) {
		t.Fatalf("socket directory holds %v", got)
	}
	if _, err := dial(x.agentPath); err == nil {
		t.Fatal("agent socket reachable while disabled")
	}
	wantDispatched(t, exchange(t, x.rootPath, frame(tStatus, nil)), tStatus)
}

type plant func(t *testing.T, x *harness, name string)

func plantFile(t *testing.T, x *harness, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(x.dir, name), []byte("FAKE-STALE"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func plantSymlink(t *testing.T, x *harness, name string) {
	t.Helper()
	outside := filepath.Join(x.top, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "evil.sock"), filepath.Join(x.dir, name)); err != nil {
		t.Fatal(err)
	}
}

func plantDanglingSymlinkToEtc(t *testing.T, x *harness, name string) {
	t.Helper()
	if err := os.Symlink("/etc/shadow", filepath.Join(x.dir, name)); err != nil {
		t.Fatal(err)
	}
}

func plantDir(t *testing.T, x *harness, name string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(x.dir, name), 0o700); err != nil {
		t.Fatal(err)
	}
}

// A pre-existing entry at a socket path means that socket is not served; it
// is never removed, followed or replaced; the other socket still is.
func TestListenPreexisting(t *testing.T) {
	plants := map[string]plant{
		"regular file":    plantFile,
		"symlink outside": plantSymlink,
		"symlink etc":     plantDanglingSymlinkToEtc,
		"directory":       plantDir,
	}
	for pname, p := range plants {
		for _, name := range []string{"agent.sock", "root.sock"} {
			t.Run(pname+"/"+name, func(t *testing.T) {
				x := sockTree(t)
				p(t, x, name)
				before, err := os.Lstat(filepath.Join(x.dir, name))
				if err != nil {
					t.Fatal(err)
				}
				srv, err := x.listen(defaultCfg())
				if err != nil {
					t.Fatalf("Listen failed although the other socket can be served: %v", err)
				}
				x.srv = srv
				a, r := srv.Serving()
				if name == "agent.sock" && (a || !r) {
					t.Fatalf("Serving %v %v, want false true", a, r)
				}
				if name == "root.sock" && (!a || r) {
					t.Fatalf("Serving %v %v, want true false", a, r)
				}
				after, err := os.Lstat(filepath.Join(x.dir, name))
				if err != nil {
					t.Fatalf("planted %s removed: %v", name, err)
				}
				if !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatalf("planted %s replaced or changed", name)
				}
				if _, err := os.Lstat(filepath.Join(x.top, "outside", "evil.sock")); err == nil {
					t.Fatal("socket created through the symlink")
				}
				x.serve()
				served := x.rootPath
				if name == "root.sock" {
					served = x.agentPath
				}
				wantDispatched(t, exchange(t, served, frame(tStatus, nil)), tStatus)
			})
		}
	}
}

func TestListenNeitherServed(t *testing.T) {
	t.Run("both planted", func(t *testing.T) {
		x := sockTree(t)
		plantFile(t, x, "agent.sock")
		plantSymlink(t, x, "root.sock")
		if srv, err := x.listen(defaultCfg()); err == nil {
			t.Fatalf("Listen succeeded with neither socket servable (%v)", srv)
		}
	})
	t.Run("agent disabled and root planted", func(t *testing.T) {
		x := sockTree(t)
		plantFile(t, x, "root.sock")
		c := defaultCfg()
		c.agentEnabled = false
		if _, err := x.listen(c); err == nil {
			t.Fatal("Listen succeeded with no socket served")
		}
		if _, err := os.Lstat(x.agentPath); !os.IsNotExist(err) {
			t.Fatal("agent.sock created while disabled")
		}
	})
	t.Run("dir descriptor and path disagree", func(t *testing.T) {
		x := sockTree(t)
		other := filepath.Join(x.top, "other")
		if err := os.Mkdir(other, 0o750); err != nil {
			t.Fatal(err)
		}
		d, err := x.pol.OpenDir(other)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if _, err := Listen(x.pol, d, x.dir, x.options(defaultCfg())); err == nil {
			t.Fatal("Listen accepted sockets that the directory descriptor does not hold")
		}
	})
	t.Run("path too long for sun_path", func(t *testing.T) {
		x := sockTree(t)
		deep := x.dir
		for len(deep) < 120 {
			deep = filepath.Join(deep, strings.Repeat("d", 20))
			if err := os.Mkdir(deep, 0o750); err != nil {
				t.Fatal(err)
			}
		}
		d, err := x.pol.OpenDir(deep)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = d.Close() }()
		if _, err := Listen(x.pol, d, deep, x.options(defaultCfg())); err == nil {
			t.Fatal("Listen accepted a socket path longer than sun_path")
		}
		// No socket at a truncated path anywhere in the tree.
		_ = filepath.WalkDir(x.top, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.Type() == fs.ModeSocket {
				t.Errorf("socket left at %s", p)
			}
			return nil
		})
	})
}

// R1 group and owner checks: a socket whose group cannot be set, or whose
// owner and group differ from the policy, is not served.
func TestListenOwnershipRefusals(t *testing.T) {
	skipIfRoot(t)
	t.Run("socket group not settable", func(t *testing.T) {
		x := sockTree(t)
		c := defaultCfg()
		c.socketGID = foreignGID(t)
		srv, err := x.listen(c)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		x.srv = srv
		if a, r := srv.Serving(); a || !r {
			t.Fatalf("Serving %v %v, want false true", a, r)
		}
		x.serve()
		wantDispatched(t, exchange(t, x.rootPath, frame(tStatus, nil)), tStatus)
	})
	t.Run("root group mismatch", func(t *testing.T) {
		x := sockTree(t)
		c := defaultCfg()
		c.rootGID = foreignGID(t)
		srv, err := x.listen(c)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		x.srv = srv
		if a, r := srv.Serving(); !a || r {
			t.Fatalf("Serving %v %v, want true false", a, r)
		}
		x.serve()
		wantDispatched(t, exchange(t, x.agentPath, frame(tStatus, nil)), tStatus)
	})
	t.Run("production options as non-root", func(t *testing.T) {
		x := sockTree(t)
		c := defaultCfg()
		c.production = true
		srv, err := x.listen(c)
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		x.srv = srv
		// root.sock must be group 0, which an unprivileged bind cannot give.
		if a, r := srv.Serving(); !a || r {
			t.Fatalf("Serving %v %v, want true false", a, r)
		}
		x.serve()
		// The production peer check refuses the agent uid on root.sock if
		// it were served; the agent socket serves the configured uid.
		cl := mustDial(t, x.agentPath)
		cl.write(frame(tStatus, nil))
		got, closed := cl.readAll(7 * time.Second)
		if !closed {
			t.Fatal("not closed")
		}
		wantDispatched(t, got, tStatus)
	})
}
