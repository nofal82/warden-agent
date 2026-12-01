//go:build wardentest

package executor

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/resultkey"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

func TestDefaultPaths(t *testing.T) {
	want := Paths{
		Conf:      "/etc/warden-executor/executor.conf",
		Seed:      "/etc/warden-executor/result-key.seed",
		SocketDir: "/run/warden-executor",
		// Trust-state and document files (#76, agent-packaging §4.3).
		ServerID:       "/etc/warden-executor/server-id",
		RootKey:        "/etc/warden-executor/root-key.pub",
		Keyset:         "/etc/warden-executor/envelope-keys/keyset",
		Catalog:        "/etc/warden-executor/catalog",
		Manifest:       "/etc/warden-executor/manifest",
		TrustState:     "/var/lib/warden-executor/trust-state",
		TrustLock:      "/var/lib/warden-executor/trust-state.lock",
		ControlPlaneCA: "/etc/warden-agent/controlplane-ca.pem",
		// The executor store (action-envelope §4.4, #77).
		Store: "/var/lib/warden-executor/envelopes",
	}
	if DefaultPaths() != want {
		t.Fatalf("DefaultPaths %+v, want %+v", DefaultPaths(), want)
	}
}

// startTree builds Top/etc (0700) and returns a Policy and Paths under it.
// Files are written only when the caller asks.
func startTree(t *testing.T) (rootfile.Policy, Paths) {
	t.Helper()
	top := t.TempDir()
	if err := chmodDir(top, 0o700); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Join(top, "etc")
	if err := os.Mkdir(etc, 0o700); err != nil {
		t.Fatal(err)
	}
	return rootfile.ForTest(ownUID(), top), Paths{
		Conf:      filepath.Join(etc, "executor.conf"),
		Seed:      filepath.Join(etc, "result-key.seed"),
		SocketDir: filepath.Join(top, "run"),
	}
}

func writeGoodFiles(t *testing.T, paths Paths) {
	t.Helper()
	writeMode(t, paths.Conf, []byte("agent_uid=998\nsocket_gid=997\n"), 0o400)
	writeMode(t, paths.Seed, bytes.Repeat([]byte{7}, 32), 0o400)
}

func bootReader() io.Reader {
	return bytes.NewReader(bytes.Repeat([]byte{0xb0}, 16))
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("entropy source failed") }

// partialThenErr returns some bytes then an error.
type partialThenErr struct{ n int }

func (r *partialThenErr) Read(b []byte) (int, error) {
	if r.n == 0 {
		return 0, errors.New("entropy source failed")
	}
	k := min(r.n, len(b))
	for i := range b[:k] {
		b[i] = 0xaa
	}
	r.n -= k
	return k, nil
}

func hardened(t *testing.T) {
	t.Helper()
	if err := resultkey.Harden(); err != nil {
		t.Fatalf("Harden: %v", err)
	}
}

func TestStartHappy(t *testing.T) {
	hardened(t)
	p, paths := startTree(t)
	writeGoodFiles(t, paths)
	s, err := Start(p, paths, bootReader())
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s.BootID != [16]byte(bytes.Repeat([]byte{0xb0}, 16)) {
		t.Fatalf("BootID %x not drawn from random", s.BootID)
	}
	if s.Key == nil || s.Conf == nil {
		t.Fatalf("Key %v Conf %v, want both set", s.Key != nil, s.Conf != nil)
	}
	if *s.Conf != (Config{AgentUID: 998, SocketGID: 997}) {
		t.Fatalf("Conf %+v", *s.Conf)
	}
	for _, c := range []wardenv1.HealthCondition{
		wardenv1.HealthCondition_HEALTH_CONDITION_RESULT_KEY_MISSING_OR_INVALID,
		wardenv1.HealthCondition_HEALTH_CONDITION_AGENT_UID_INVALID,
	} {
		if slices.Contains(s.Health, c) {
			t.Fatalf("unexpected health condition %v", c)
		}
	}
	if !s.ExecuteAllowed() || !s.AgentSocketAllowed() {
		t.Fatal("both gates should be open with valid key and config")
	}
}

func TestStartRandomFailures(t *testing.T) {
	cases := []struct {
		name string
		r    io.Reader
	}{
		{"erroring reader", errReader{}},
		{"empty reader", bytes.NewReader(nil)},
		{"short reader 15 bytes", bytes.NewReader(bytes.Repeat([]byte{1}, 15))},
		{"one byte", bytes.NewReader([]byte{1})},
		{"partial then error", &partialThenErr{n: 8}},
		{"15 then error", &partialThenErr{n: 15}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hardened(t)
			p, paths := startTree(t)
			writeGoodFiles(t, paths)
			s, err := Start(p, paths, tc.r)
			if err == nil {
				t.Fatal("Start succeeded without a full 16-byte boot_id")
			}
			if s != nil {
				t.Fatal("State returned with error (must fail closed)")
			}
		})
	}
	t.Run("nil reader", func(t *testing.T) {
		p, paths := startTree(t)
		writeGoodFiles(t, paths)
		s, err := Start(p, paths, nil)
		if err == nil || s != nil {
			t.Fatal("nil random source accepted")
		}
	})
}

func TestStartReadsOnlyBootID(t *testing.T) {
	hardened(t)
	p, paths := startTree(t)
	writeGoodFiles(t, paths)
	src := make([]byte, 32)
	for i := range src {
		src[i] = byte(i)
	}
	s, err := Start(p, paths, bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if s.BootID != [16]byte(src[:16]) {
		t.Fatalf("BootID %x, want first 16 bytes of random", s.BootID)
	}
}

func TestStartMissingBoth(t *testing.T) {
	hardened(t)
	p, paths := startTree(t)
	s, err := Start(p, paths, bootReader())
	if err != nil {
		t.Fatalf("Start must still succeed (R31, R16): %v", err)
	}
	if s.Key != nil {
		t.Fatal("Key set although the seed is missing")
	}
	if s.Conf != nil {
		t.Fatal("Conf set although executor.conf is missing (no default uid, R16)")
	}
	for _, c := range []wardenv1.HealthCondition{
		wardenv1.HealthCondition_HEALTH_CONDITION_RESULT_KEY_MISSING_OR_INVALID,
		wardenv1.HealthCondition_HEALTH_CONDITION_AGENT_UID_INVALID,
	} {
		if !slices.Contains(s.Health, c) {
			t.Fatalf("health %v lacks %v", s.Health, c)
		}
	}
	if s.ExecuteAllowed() {
		t.Fatal("ExecuteAllowed with no result key (R31)")
	}
	if s.AgentSocketAllowed() {
		t.Fatal("AgentSocketAllowed with no config (R16)")
	}
}

func TestStartBadKeyOnly(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		mode fs.FileMode
	}{
		{"seed 31 bytes", bytes.Repeat([]byte{7}, 31), 0o400},
		{"seed 33 bytes", bytes.Repeat([]byte{7}, 33), 0o400},
		{"seed 0 bytes", nil, 0o400},
		{"seed 64 bytes", bytes.Repeat([]byte{7}, 64), 0o400},
		{"seed mode 0600", bytes.Repeat([]byte{7}, 32), 0o600},
		{"seed mode 0644", bytes.Repeat([]byte{7}, 32), 0o644},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hardened(t)
			p, paths := startTree(t)
			writeMode(t, paths.Conf, []byte("agent_uid=998\nsocket_gid=997\n"), 0o400)
			writeMode(t, paths.Seed, tc.data, tc.mode)
			s, err := Start(p, paths, bootReader())
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if s.Key != nil || s.ExecuteAllowed() {
				t.Fatal("invalid seed produced a usable key")
			}
			if !slices.Contains(s.Health, wardenv1.HealthCondition_HEALTH_CONDITION_RESULT_KEY_MISSING_OR_INVALID) {
				t.Fatalf("health %v lacks RESULT_KEY_MISSING_OR_INVALID", s.Health)
			}
			if s.Conf == nil || !s.AgentSocketAllowed() {
				t.Fatal("a bad key must not disable a good config")
			}
			if slices.Contains(s.Health, wardenv1.HealthCondition_HEALTH_CONDITION_AGENT_UID_INVALID) {
				t.Fatal("AGENT_UID_INVALID reported with a valid config")
			}
		})
	}
}

func TestStartSymlinkedSeed(t *testing.T) {
	hardened(t)
	p, paths := startTree(t)
	writeGoodFiles(t, paths)
	real := paths.Seed + ".real"
	if err := os.Rename(paths.Seed, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, paths.Seed); err != nil {
		t.Fatal(err)
	}
	s, err := Start(p, paths, bootReader())
	if err != nil {
		t.Fatal(err)
	}
	if s.Key != nil || s.ExecuteAllowed() {
		t.Fatal("symlinked seed loaded")
	}
}

func TestStartBadConfigOnly(t *testing.T) {
	cases := []struct {
		name string
		data string
		mode fs.FileMode
	}{
		{"uid 0", "agent_uid=0\nsocket_gid=997\n", 0o400},
		{"gid 0", "agent_uid=998\nsocket_gid=0\n", 0o400},
		{"swapped", "socket_gid=997\nagent_uid=998\n", 0o400},
		{"mode 0644", "agent_uid=998\nsocket_gid=997\n", 0o644},
		{"empty", "", 0o400},
		{"CRLF", "agent_uid=998\r\nsocket_gid=997\r\n", 0o400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hardened(t)
			p, paths := startTree(t)
			writeMode(t, paths.Seed, bytes.Repeat([]byte{7}, 32), 0o400)
			writeMode(t, paths.Conf, []byte(tc.data), tc.mode)
			s, err := Start(p, paths, bootReader())
			if err != nil {
				t.Fatalf("Start: %v", err)
			}
			if s.Conf != nil || s.AgentSocketAllowed() {
				t.Fatalf("invalid config produced %+v", s.Conf)
			}
			if !slices.Contains(s.Health, wardenv1.HealthCondition_HEALTH_CONDITION_AGENT_UID_INVALID) {
				t.Fatalf("health %v lacks AGENT_UID_INVALID", s.Health)
			}
			if s.Key == nil || !s.ExecuteAllowed() {
				t.Fatal("a bad config must not disable a good key")
			}
		})
	}
}

func TestStateZeroValueFailsClosed(t *testing.T) {
	var s State
	if s.ExecuteAllowed() || s.AgentSocketAllowed() {
		t.Fatal("zero State opens a gate")
	}
}

// --- PrepareSocketDir (agent-packaging R12) ---

func socketTree(t *testing.T, mode fs.FileMode) (rootfile.Policy, string) {
	t.Helper()
	top := t.TempDir()
	if err := chmodDir(top, 0o700); err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(top, "run")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = chmodDir(d, 0o700) })
	return rootfile.ForTest(ownUID(), top), d
}

func TestPrepareSocketDirHappy(t *testing.T) {
	for _, start := range []fs.FileMode{0o700, 0o750, 0o755, 0o500} {
		p, d := socketTree(t, start)
		gid := ownGID()
		f, err := PrepareSocketDir(p, d, gid)
		if err != nil {
			t.Fatalf("PrepareSocketDir from %o: %v", start, err)
		}
		st, err := os.Lstat(d)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o750 || st.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			t.Fatalf("mode %v after prepare, want 0750", st.Mode())
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			t.Fatal("no Stat_t")
		}
		if sys.Uid != p.UID() || sys.Gid != gid {
			t.Fatalf("owner %d:%d, want %d:%d", sys.Uid, sys.Gid, p.UID(), gid)
		}
	}
}

func TestPrepareSocketDirRefusals(t *testing.T) {
	gid := ownGID()
	t.Run("symlink final dir", func(t *testing.T) {
		p, d := socketTree(t, 0o700)
		link := filepath.Join(p.Top(), "runlink")
		if err := os.Symlink(d, link); err != nil {
			t.Fatal(err)
		}
		f, err := PrepareSocketDir(p, link, gid)
		if err == nil {
			_ = f.Close()
			t.Fatal("symlinked socket directory accepted")
		}
		if !errors.Is(err, rootfile.ErrUnsafe) {
			t.Fatalf("err %v does not wrap ErrUnsafe", err)
		}
		st, _ := os.Stat(d)
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("symlink target was changed to %v", st.Mode())
		}
	})
	t.Run("symlink to directory outside Top", func(t *testing.T) {
		p, _ := socketTree(t, 0o700)
		outside := t.TempDir()
		if err := chmodDir(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(p.Top(), "runlink")
		if err := os.Symlink(outside, link); err != nil {
			t.Fatal(err)
		}
		if f, err := PrepareSocketDir(p, link, gid); err == nil {
			_ = f.Close()
			t.Fatal("symlink outside Top accepted")
		}
		st, _ := os.Stat(outside)
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("outside directory was changed to %v", st.Mode())
		}
	})
	t.Run("parent group-writable", func(t *testing.T) {
		p, d := socketTree(t, 0o700)
		if err := chmodDir(p.Top(), 0o770); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chmodDir(p.Top(), 0o700) })
		if f, err := PrepareSocketDir(p, d, gid); err == nil {
			_ = f.Close()
			t.Fatal("group-writable parent accepted")
		}
	})
	t.Run("parent other-writable", func(t *testing.T) {
		p, d := socketTree(t, 0o700)
		if err := chmodDir(p.Top(), 0o703); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = chmodDir(p.Top(), 0o700) })
		if f, err := PrepareSocketDir(p, d, gid); err == nil {
			_ = f.Close()
			t.Fatal("other-writable parent accepted")
		}
	})
	t.Run("wrong owner", func(t *testing.T) {
		p, d := socketTree(t, 0o700)
		p = rootfile.ForTest(p.UID()+1, p.Top())
		if f, err := PrepareSocketDir(p, d, gid); err == nil {
			_ = f.Close()
			t.Fatal("directory with another owner accepted")
		}
		st, _ := os.Stat(d)
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("refused directory was still changed to %v", st.Mode())
		}
	})
	t.Run("group not settable", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can set any group")
		}
		p, d := socketTree(t, 0o700)
		groups, err := os.Getgroups()
		if err != nil {
			t.Fatal(err)
		}
		var foreign uint32 = 4294967294
		member := func(g int) bool { return int64(g) == int64(foreign) }
		for slices.ContainsFunc(groups, member) || foreign == ownGID() {
			foreign--
		}
		if f, err := PrepareSocketDir(p, d, foreign); err == nil {
			_ = f.Close()
			t.Fatal("fchown to a group the process cannot set reported success")
		}
	})
	// fchown with gid 0xffffffff means "leave the group unchanged"; it must
	// not pass as a successful group change.
	t.Run("gid 4294967295", func(t *testing.T) {
		for _, g := range []uint32{4294967295} {
			p, d := socketTree(t, 0o700)
			if f, err := PrepareSocketDir(p, d, g); err == nil {
				_ = f.Close()
				t.Fatalf("gid %d accepted", g)
			}
		}
	})
	t.Run("regular file", func(t *testing.T) {
		p, _ := socketTree(t, 0o700)
		file := filepath.Join(p.Top(), "file")
		writeMode(t, file, []byte("x"), 0o600)
		if f, err := PrepareSocketDir(p, file, gid); err == nil {
			_ = f.Close()
			t.Fatal("regular file accepted as socket directory")
		}
	})
	t.Run("missing", func(t *testing.T) {
		p, _ := socketTree(t, 0o700)
		if f, err := PrepareSocketDir(p, filepath.Join(p.Top(), "nope"), gid); err == nil {
			_ = f.Close()
			t.Fatal("missing directory accepted")
		}
	})
	t.Run("path shape", func(t *testing.T) {
		p, d := socketTree(t, 0o700)
		for _, path := range []string{"", "run", d + "/", p.Top() + "/./run", p.Top() + "/x/../run", "/tmp", "/run/warden-executor"} {
			if f, err := PrepareSocketDir(p, path, gid); err == nil {
				_ = f.Close()
				t.Fatalf("path %q accepted", path)
			}
		}
	})
	t.Run("world-writable socket dir", func(t *testing.T) {
		p, d := socketTree(t, 0o777)
		if f, err := PrepareSocketDir(p, d, gid); err == nil {
			_ = f.Close()
			t.Fatal("world-writable socket directory accepted (another user may have planted entries)")
		}
	})
}

// ownGID is the test process gid as uint32, bounds-checked.
func ownGID() uint32 {
	g := os.Getgid()
	if g < 0 || g > math.MaxUint32 {
		panic("gid out of range")
	}
	return uint32(g)
}
