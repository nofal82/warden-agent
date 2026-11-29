package ipcserver

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestNextPause: accept errors back off from 5 ms, doubling to at most
// 1 s, so fd exhaustion cannot spin the accept loop (security review #75).
func TestNextPause(t *testing.T) {
	d := time.Duration(0)
	want := []time.Duration{5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000}
	for i, w := range want {
		d = nextPause(d)
		if d != w*time.Millisecond {
			t.Fatalf("step %d: %v, want %v", i, d, w*time.Millisecond)
		}
	}
}

// TestCheckListenerRefuses covers every R1 descriptor check.
func TestCheckListenerRefuses(t *testing.T) {
	dir := t.TempDir()
	plain, err := unix.Open(filepath.Join(dir, "plain"), unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(plain) }()
	if err := checkListener(plain, "/x"); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("regular file accepted: %v", err)
	}
	if err := checkListener(-1, "/x"); err == nil {
		t.Fatal("bad descriptor accepted")
	}
	dgram, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(dgram) }()
	if err := checkListener(dgram, "/x"); err == nil || !strings.Contains(err.Error(), "SOCK_STREAM") {
		t.Fatalf("datagram socket accepted: %v", err)
	}
	path := filepath.Join(dir, "s.sock")
	for _, cloexec := range []bool{true, false} {
		flags := unix.SOCK_STREAM
		if cloexec {
			flags |= unix.SOCK_CLOEXEC
		}
		fd, err := unix.Socket(unix.AF_UNIX, flags, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(path)
		if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
			t.Fatal(err)
		}
		if cloexec {
			if err := checkListener(fd, path+"x"); err == nil || !strings.Contains(err.Error(), "not bound") {
				t.Fatalf("wrong path accepted: %v", err)
			}
			if err := checkListener(fd, path); err != nil {
				t.Fatalf("good socket refused: %v", err)
			}
		} else if err := checkListener(fd, path); err == nil || !strings.Contains(err.Error(), "close-on-exec") {
			t.Fatalf("socket without close-on-exec accepted: %v", err)
		}
		_ = unix.Close(fd)
	}
}

// TestLogBudgetFlush: the drop summary is written by the minute flush even
// when no later event arrives (R48).
func TestLogBudgetFlush(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	now := time.Unix(1_000_000, 0)
	l := newLogBudget(now)
	for i := 0; i < 60; i++ {
		l.event(now, "THROTTLED", 1, 2, TypeStatus, 0)
	}
	l.flush(now.Add(30 * time.Second))
	if strings.Contains(buf.String(), "dropped") {
		t.Fatal("summary written before a minute passed")
	}
	l.flush(now.Add(time.Minute))
	if !strings.Contains(buf.String(), "count=10") {
		t.Fatalf("no summary of the 10 dropped lines:\n%s", buf.String())
	}
}
