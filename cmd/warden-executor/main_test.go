//go:build wardentest

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nofal82/warden-agent/internal/executor"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// tree builds a root-like layout owned by the test user.
func tree(t *testing.T) (rootfile.Policy, executor.Paths) {
	t.Helper()
	top := t.TempDir() // created 0700 by the testing package
	etc := filepath.Join(top, "etc")
	run := filepath.Join(top, "run")
	for _, d := range []string{etc, run} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	gid := os.Getgid()
	conf := "agent_uid=1000\nsocket_gid=" + strconv.Itoa(gid) + "\n"
	write(t, filepath.Join(etc, "executor.conf"), []byte(conf), 0o400)
	write(t, filepath.Join(etc, "result-key.seed"), bytes.Repeat([]byte{7}, 32), 0o400)
	return rootfile.ForTest(ownUID(), top), executor.Paths{
		Conf:      filepath.Join(etc, "executor.conf"),
		Seed:      filepath.Join(etc, "result-key.seed"),
		SocketDir: run,
		// No trust files: the trust state fails closed (#76).
		ServerID: filepath.Join(etc, "server-id"), RootKey: filepath.Join(etc, "root-key.pub"),
		Keyset: filepath.Join(etc, "keyset"), Catalog: filepath.Join(etc, "catalog"),
		Manifest: filepath.Join(etc, "manifest"), TrustState: filepath.Join(etc, "trust-state"),
		TrustLock: filepath.Join(etc, "trust-state.lock"), ControlPlaneCA: filepath.Join(etc, "controlplane-ca.pem"),
	}
}

// ownUID is the test process uid as uint32, bounds-checked.
func ownUID() uint32 {
	u := os.Getuid()
	if u < 0 || u > math.MaxUint32 {
		panic("uid out of range")
	}
	return uint32(u)
}

func write(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func cancelled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestProductionPolicy(t *testing.T) {
	if got := productionPolicy(); got != rootfile.ForTest(0, "/") {
		t.Fatalf("production policy %+v, want {UID:0 Top:/}", got)
	}
}

func TestRunRefusesArguments(t *testing.T) {
	p, paths := tree(t)
	if got := run(cancelled(), []string{"--config=/tmp/x"}, p, paths, bytes.NewReader(make([]byte, 16))); got != 2 {
		t.Fatalf("exit %d, want 2", got)
	}
}

func TestRunFailsClosedWithoutEntropy(t *testing.T) {
	p, paths := tree(t)
	if got := run(cancelled(), nil, p, paths, failingReader{}); got != 1 {
		t.Fatalf("exit %d, want 1", got)
	}
}

func TestRunStartsAndStopsOnSignal(t *testing.T) {
	p, paths := tree(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, p, paths, bytes.NewReader(make([]byte, 16))) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case got := <-done:
		if got != 0 {
			t.Fatalf("exit %d, want 0", got)
		}
	case <-time.After(5 * time.Second): // R34: idle executor exits within 5 s
		t.Fatal("executor did not exit after the stop signal")
	}
	st, err := os.Stat(paths.SocketDir)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o750 {
		t.Fatalf("socket dir mode %v, want 0750 (R12)", st.Mode().Perm())
	}
}

func TestRunSurvivesMissingConfigAndBadSocketDir(t *testing.T) {
	p, paths := tree(t)
	if err := os.Remove(paths.Conf); err != nil {
		t.Fatal(err)
	}
	if got := run(cancelled(), nil, p, paths, bytes.NewReader(make([]byte, 16))); got != 0 {
		t.Fatalf("exit %d, want 0 (R16: root socket only, no default uid)", got)
	}
	p2, paths2 := tree(t)
	paths2.SocketDir = filepath.Join(p2.Top(), "missing")
	if got := run(cancelled(), nil, p2, paths2, bytes.NewReader(make([]byte, 16))); got != 0 {
		t.Fatalf("exit %d, want 0 (R12: serve no socket, keep running)", got)
	}
}

// TestUnitMatchesSpec pins the security-critical directives of
// agent-packaging §4.7.2 in the shipped unit file.
func TestUnitMatchesSpec(t *testing.T) {
	f, err := os.Open("../../packaging/systemd/warden-executor.service")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	got := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			if _, dup := got[k]; dup {
				t.Fatalf("directive %s set twice", k)
			}
			got[k] = v
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"ExecStart":               "/usr/local/libexec/warden/warden-executor",
		"NoNewPrivileges":         "yes",
		"CapabilityBoundingSet":   "CAP_CHOWN",
		"AmbientCapabilities":     "",
		"PrivateNetwork":          "yes",
		"RestrictAddressFamilies": "AF_UNIX",
		"IPAddressDeny":           "any",
		"ProtectSystem":           "strict",
		"ReadWritePaths":          "/etc/warden-executor /var/lib/warden-executor",
		"RuntimeDirectory":        "warden-executor",
		"RuntimeDirectoryMode":    "0750",
		"StateDirectoryMode":      "0700",
		"LimitCORE":               "0",
		"UMask":                   "0077",
		"MemoryMax":               "64M",
		"TasksMax":                "256",
		"KillMode":                "mixed",
		"TimeoutStopSec":          "330s",
		"Restart":                 "on-failure",
		"RestartSec":              "5s",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s=%q, want %q", k, got[k], v)
		}
	}
	for _, k := range []string{"User", "Environment", "PrivatePIDs", "PrivateUsers"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s must not be set (§4.7.2)", k)
		}
	}
}

// TestRunServesStatusNotExecute: STATUS is answered (reply type 0x81, #76)
// even with the trust state failed closed; since #77 an EXECUTE of length 0
// gets a signed MALFORMED result (0x82) and no primitive runs (executor-ipc R43).
func TestRunServesStatusNotExecute(t *testing.T) {
	p, paths := tree(t)
	conf := "agent_uid=" + strconv.Itoa(os.Getuid()) + "\nsocket_gid=" + strconv.Itoa(os.Getgid()) + "\n"
	if err := os.Remove(paths.Conf); err != nil {
		t.Fatal(err)
	}
	write(t, paths.Conf, []byte(conf), 0o400)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, p, paths, bytes.NewReader(make([]byte, 16))) }()
	sock := filepath.Join(paths.SocketDir, "agent.sock")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Lstat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent socket never appeared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, req := range [][]byte{
		{1, 0x01, 0, 0, 0, 0, 0, 0}, // STATUS: Dispatch, answered
		{1, 0x02, 0, 0, 0, 0, 0, 0}, // EXECUTE length 0: Early, a signed MALFORMED result (#77)
	} {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		out := make([]byte, 64)
		n, _ := c.Read(out)
		if req[1] == 0x01 && (n < 8 || out[1] != 0x81) {
			t.Fatalf("STATUS answered with %d bytes %x, want a 0x81 reply", n, out[:n])
		}
		if req[1] == 0x02 && (n < 8 || out[1] != 0x82) {
			t.Fatalf("EXECUTE answered with %d bytes %x, want a 0x82 reply", n, out[:n])
		}
		_ = c.Close()
	}
	cancel()
	if got := <-done; got != 0 {
		t.Fatalf("exit %d, want 0", got)
	}
}
