//go:build linux

package ipc_test

import (
	"bytes"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/nofal82/warden-agent/internal/ipc"
)

// TestFakeExecutorSelfCheck proves the harness, independent of the client:
// the fake records the request frame and writes the scripted reply.
func TestFakeExecutorSelfCheck(t *testing.T) {
	t.Parallel()
	want := validStatusFrame(t)
	f := newFake(t, write(want))
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(t.Context(), "unix", filepath.Join(f.dir, ipc.AgentSocket))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	req := frame(byte(ipc.TypeStatus), challenge32())
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("reply %x, want %x", got, want)
	}
	recs := f.Records()
	if len(recs) != 1 || !bytes.Equal(append(recs[0].header, recs[0].payload...), req) || recs[0].total != len(req) {
		t.Fatalf("records = %+v", recs)
	}
}
