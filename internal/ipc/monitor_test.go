//go:build linux

package ipc_test

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

func full(v bool) func() bool { return func() bool { return v } }

// R46, R47: Start reflects the first STATUS, and is sent even when the
// outbox is full; a refusal to STATUS counts as unavailable.
func TestMonitorStart(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		reply step
		full  bool
		want  bool
	}{
		{"valid signed status", write(validStatusFrame(t)), false, true},
		{"valid unsigned status, outbox full", write(frame(0x81, statusUnsignedPayload(t))), true, true},
		{"no reply", closeNoReply(), false, false},
		{"THROTTLED refusal", write(refusalFrame(t, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED)), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, tc.reply)
			m := ipc.NewMonitor(client(t, f.dir), full(tc.full), nil)
			if m.Available() {
				t.Fatal("Available before Start")
			}
			if got := m.Start(contextFor()); got != tc.want || m.Available() != tc.want {
				t.Fatalf("Start = %v, Available = %v, want %v", got, m.Available(), tc.want)
			}
			if n := len(f.Records()); n != 1 {
				t.Fatalf("%d STATUS sent, want 1", n)
			}
		})
	}
}

// R47: a control-plane STATUS request is not sent while the outbox is
// full, and carries the challenge otherwise; onReply gets the exact reply.
func TestMonitorRequest(t *testing.T) {
	t.Parallel()
	t.Run("outbox full sends nothing", func(t *testing.T) {
		t.Parallel()
		f := newFake(t, write(validStatusFrame(t)))
		m := ipc.NewMonitor(client(t, f.dir), full(true), nil)
		if m.Request(contextFor(), challenge32()) {
			t.Fatal("Request succeeded while the outbox is full")
		}
		if n := len(f.Records()); n != 0 {
			t.Fatalf("%d connections, want none", n)
		}
	})
	t.Run("challenge passed, reply delivered, then failure flips health", func(t *testing.T) {
		t.Parallel()
		f := newFake(t, write(validStatusFrame(t)), closeNoReply())
		var got []ipc.Reply
		m := ipc.NewMonitor(client(t, f.dir), full(false), func(r ipc.Reply) { got = append(got, r) })
		if !m.Request(contextFor(), challenge32()) || !m.Available() {
			t.Fatal("first Request failed")
		}
		if m.Request(contextFor(), challenge32()) || m.Available() {
			t.Fatal("Available stayed true after a failed STATUS")
		}
		recs := f.Records()
		if len(recs) != 2 || !bytes.Equal(recs[0].payload, challenge32()) || recs[0].header[1] != byte(ipc.TypeStatus) {
			t.Fatalf("STATUS requests = %+v, want two with the challenge", recs)
		}
		want := marshal(t, signedDoc(testKeyID, "warden/v1/executor-status", opaqueBody))
		if len(got) != 1 || !bytes.Equal(got[0].Signed, want) {
			t.Fatalf("onReply got %d replies, want the one valid reply byte for byte", len(got))
		}
	})
}

// R47: Run sends a STATUS every interval and skips ticks while the outbox
// is full.
func TestMonitorRun(t *testing.T) {
	t.Parallel()
	f := newFake(t, write(validStatusFrame(t)))
	var isFull atomic.Bool
	isFull.Store(true)
	m := ipc.NewMonitor(client(t, f.dir), isFull.Load, nil)
	m.SetInterval(10 * time.Millisecond)
	ctx, cancel := context.WithCancel(contextFor())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); m.Run(ctx) }()
	defer func() { cancel(); wg.Wait() }()

	time.Sleep(150 * time.Millisecond)
	if n := f.conns(); n != 0 {
		t.Fatalf("%d STATUS sent while the outbox was full, want none", n)
	}
	isFull.Store(false)
	deadline := time.Now().Add(3 * time.Second)
	for f.conns() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := f.conns(); n < 2 {
		t.Fatalf("%d STATUS sent after the outbox drained, want at least 2", n)
	}
	if !m.Available() {
		t.Fatal("Available false after valid periodic STATUS replies")
	}
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}
