//go:build linux

package ipc_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// selfUID is the test user's uid; tests use it in place of root for the
// R5 owner and peer checks.
var selfUID = uint32(os.Getuid()) //nolint:gosec // uid fits in uint32 on Linux

// Test-only Ed25519 key built at runtime from a repeated seed byte. It is
// not a secret and signs nothing outside these tests.
var (
	testPriv  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	testPub   = testPriv.Public().(ed25519.PublicKey)
	testKeyID = func() []byte { s := sha256.Sum256(testPub); return s[:] }()
)

// stepMode is what the fake executor does after reading a request.
type stepMode int

const (
	modeWrite stepMode = iota // write reply bytes, then close
	modeClose                 // close without writing
	modeStall                 // write reply bytes (may be none), then hold the connection open
)

type step struct {
	mode  stepMode
	reply []byte
	delay time.Duration // wait between reading the request and replying
	// gate, if not nil, holds the reply (or the close) until it is closed:
	// a test releases it after the caller has seen its timeout, so the
	// order never depends on the runner's speed.
	gate chan struct{}
	// trickle, if not zero, writes the reply one byte at a time with this
	// gap between bytes (a peer feeding the read deadline, R28a).
	trickle time.Duration
}

func write(b []byte) step      { return step{mode: modeWrite, reply: b} }
func closeNoReply() step       { return step{mode: modeClose} }
func stallAfter(b []byte) step { return step{mode: modeStall, reply: b} }
func delayed(b []byte, d time.Duration) step {
	return step{mode: modeWrite, reply: b, delay: d}
}

// gated holds the reply b until gate is closed.
func gated(b []byte, gate chan struct{}) step {
	return step{mode: modeWrite, reply: b, gate: gate}
}

// trickled writes b one byte every gap.
func trickled(b []byte, gap time.Duration) step {
	return step{mode: modeWrite, reply: b, trickle: gap}
}

// record is one connection as the fake executor saw it.
type record struct {
	header  []byte // up to 8 bytes
	payload []byte
	total   int // all bytes received
}

// fakeExecutor is a Unix listener at <dir>/agent.sock that answers one
// scripted step per accepted connection; steps past the end repeat the
// last step.
type fakeExecutor struct {
	t    testing.TB
	dir  string
	ln   *net.UnixListener
	done chan struct{}
	wg   sync.WaitGroup
	once sync.Once

	mu        sync.Mutex
	steps     []step
	next      int
	records   []record
	active    int
	maxActive int
}

// newFakeDir creates a 0750 socket directory owned by the test user.
func newFakeDir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil { //nolint:gosec // test socket directory
		t.Fatalf("chmod: %v", err)
	}
	return dir
}

// listenAt binds a Unix listener at dir/name through /proc/self/fd so the
// sun_path limit never depends on the temporary directory's length.
func listenAt(t testing.TB, dir, name string) *net.UnixListener {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", dir, err)
	}
	defer func() { _ = unix.Close(fd) }()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: fmt.Sprintf("/proc/self/fd/%d/%s", fd, name), Net: "unix"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ln.SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = os.Remove(filepath.Join(dir, name)) })
	return ln
}

// newFake starts a fake executor in a fresh directory.
func newFake(t testing.TB, steps ...step) *fakeExecutor {
	t.Helper()
	return newFakeIn(t, newFakeDir(t), ipc.AgentSocket, steps...)
}

func newFakeIn(t testing.TB, dir, name string, steps ...step) *fakeExecutor {
	t.Helper()
	if len(steps) == 0 {
		steps = []step{closeNoReply()}
	}
	f := &fakeExecutor{t: t, dir: dir, ln: listenAt(t, dir, name), done: make(chan struct{}), steps: steps}
	f.wg.Add(1)
	go f.serve()
	t.Cleanup(f.Close)
	return f
}

// script replaces the steps and restarts at the first one.
func (f *fakeExecutor) script(steps ...step) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.steps, f.next = steps, 0
}

func (f *fakeExecutor) serve() {
	defer f.wg.Done()
	for {
		conn, err := f.ln.AcceptUnix()
		if err != nil {
			return
		}
		f.mu.Lock()
		i := f.next
		if i >= len(f.steps) {
			i = len(f.steps) - 1
		}
		s := f.steps[i]
		f.next++
		f.mu.Unlock()
		f.wg.Add(1)
		go f.handle(conn, s)
	}
}

func (f *fakeExecutor) handle(conn *net.UnixConn, s step) {
	defer f.wg.Done()
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rec record
	h := make([]byte, 8)
	n, _ := io.ReadFull(conn, h)
	rec.header, rec.total = h[:n], n
	if n == 8 {
		l := binary.BigEndian.Uint32(h[4:])
		if l > 1<<20 {
			l = 1 << 20
		}
		p := make([]byte, l)
		m, _ := io.ReadFull(conn, p)
		rec.payload, rec.total = p[:m], n+m
	}
	f.mu.Lock()
	f.records = append(f.records, rec)
	if rec.total > 0 {
		f.active++
		if f.active > f.maxActive {
			f.maxActive = f.active
		}
	}
	f.mu.Unlock()
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-f.done:
		}
	}
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-f.done:
		}
	}
	f.mu.Lock()
	if rec.total > 0 {
		f.active--
	}
	f.mu.Unlock()
	if rec.total == 0 {
		return // a refusing client wrote nothing: never answer it
	}
	if s.trickle > 0 {
		f.trickle(conn, s.reply, s.trickle)
		return
	}
	if s.mode != modeClose && len(s.reply) > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write(s.reply)
	}
	if s.mode == modeStall {
		<-f.done
	}
}

// trickle writes b one byte at a time, gap apart, until it is all written,
// the client closes (write error) or the fake is closed.
func (f *fakeExecutor) trickle(conn *net.UnixConn, b []byte, gap time.Duration) {
	for i := range b {
		if i > 0 {
			select {
			case <-time.After(gap):
			case <-f.done:
				return
			}
		}
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(b[i : i+1]); err != nil {
			return
		}
	}
}

// Close stops the listener and waits for every handler.
func (f *fakeExecutor) Close() {
	f.once.Do(func() {
		close(f.done)
		_ = f.ln.Close()
		f.wg.Wait()
	})
}

// Records closes the fake and returns what it saw.
func (f *fakeExecutor) Records() []record {
	f.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]record(nil), f.records...)
}

// conns returns the accepted connection count so far, without closing.
func (f *fakeExecutor) conns() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.next
}

func (f *fakeExecutor) maxConcurrent() int {
	f.Close()
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxActive
}

// client returns a Client for dir with the test user in place of root and
// short timeouts.
func client(t testing.TB, dir string) *ipc.Client {
	t.Helper()
	c := ipc.NewForTest(t, ipc.Config{Dir: dir}, selfUID, selfUID)
	c.SetTimeouts(time.Second, time.Second, time.Second, time.Second)
	return c
}

// --- frames and payloads ---

func header(version, typ byte, reserved uint16, length uint32) []byte {
	h := make([]byte, 8)
	h[0], h[1] = version, typ
	binary.BigEndian.PutUint16(h[2:], reserved)
	binary.BigEndian.PutUint32(h[4:], length)
	return h
}

func frame(typ byte, payload []byte) []byte {
	return append(header(1, typ, 0, uint32(len(payload))), payload...) //nolint:gosec // test payloads are small
}

func marshal(t testing.TB, m proto.Message) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

// signedDoc builds a SignedDocument with an Ed25519 signature over
// domain || 0x00 || body (§4.4).
func signedDoc(keyID []byte, domain string, body []byte) *wardenv1.SignedDocument {
	msg := append(append([]byte(domain), 0), body...)
	return &wardenv1.SignedDocument{KeyId: keyID, Body: body, Signature: ed25519.Sign(testPriv, msg)}
}

func resultBody(t testing.TB) []byte {
	return marshal(t, &wardenv1.ExecutorResultBody{
		FormatVersion: 1,
		Outcome:       wardenv1.ExecutorOutcome_EXECUTOR_OUTCOME_REJECTED,
		RejectionCode: wardenv1.EnvelopeRejectionCode_ENVELOPE_REJECTION_CODE_MALFORMED,
		ReceivedAt:    1,
		SignedAt:      2,
		BootId:        bytes.Repeat([]byte{0x07}, 16),
	})
}

// opaqueBody is a stand-in status or trust body: the agent never decodes
// it (R6).
var opaqueBody = []byte("FAKE-STATUS-BODY-0001")

func statusSignedPayload(t testing.TB, keyID []byte) []byte {
	return marshal(t, &wardenv1.StatusReply{Signed: signedDoc(keyID, "warden/v1/executor-status", opaqueBody)})
}

func statusUnsignedPayload(t testing.TB) []byte {
	return marshal(t, &wardenv1.StatusReply{UnsignedBody: opaqueBody})
}

func executePayload(t testing.TB, keyID []byte) []byte {
	return marshal(t, &wardenv1.ExecuteReply{
		SignedResult:    signedDoc(keyID, "warden/v1/executor-result", resultBody(t)),
		PrimitiveResult: &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED, StartedAt: 1, FinishedAt: 2},
	})
}

func trustPayload(t testing.TB, keyID []byte) []byte {
	return marshal(t, &wardenv1.TrustInstallReply{Signed: signedDoc(keyID, "warden/v1/executor-trust-result", opaqueBody)})
}

func refusalPayload(t testing.TB, code wardenv1.IpcRefusalCode) []byte {
	return marshal(t, &wardenv1.IpcRefusal{Code: code})
}

func validStatusFrame(t testing.TB) []byte  { return frame(0x81, statusSignedPayload(t, testKeyID)) }
func validExecuteFrame(t testing.TB) []byte { return frame(0x82, executePayload(t, testKeyID)) }
func validTrustFrame(t testing.TB) []byte   { return frame(0x85, trustPayload(t, testKeyID)) }

func refusalFrame(t testing.TB, code wardenv1.IpcRefusalCode) []byte {
	return frame(ipc.ReplyRefusal, refusalPayload(t, code))
}

// rawSignedDoc hand-encodes a SignedDocument field by field in the given
// order, for encodings the generated marshaller never writes.
func rawSignedDoc(fields ...rawField) []byte {
	var b []byte
	for _, f := range fields {
		b = protowire.AppendTag(b, f.num, protowire.BytesType)
		b = protowire.AppendBytes(b, f.val)
	}
	return b
}

type rawField struct {
	num protowire.Number
	val []byte
}

// lenField wraps b as a length-delimited field.
func lenField(num protowire.Number, b []byte) []byte {
	out := protowire.AppendTag(nil, num, protowire.BytesType)
	return protowire.AppendBytes(out, b)
}

// fakeEnvelope stands in for SignedEnvelope bytes; the agent sends them
// unchanged and never parses them.
func fakeEnvelope(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i%251 + 1)
	}
	return b
}

func challenge32() []byte { return bytes.Repeat([]byte{0xc4}, ipc.ChallengeBytes) }

// call runs one request of the given type against c.
func call(c *ipc.Client, typ ipc.Type, payload []byte) (ipc.Reply, error) {
	ctx := contextFor()
	switch typ {
	case ipc.TypeStatus:
		return c.Status(ctx, payload)
	case ipc.TypeExecute:
		return c.Execute(ctx, payload)
	case ipc.TypeInstallManifest:
		return c.InstallManifest(ctx, payload)
	}
	return ipc.Reply{}, errors.New("unknown type")
}

// requestFor returns a valid request payload for typ.
func requestFor(typ ipc.Type) []byte {
	switch typ {
	case ipc.TypeExecute:
		return fakeEnvelope(64)
	case ipc.TypeInstallManifest:
		return fakeEnvelope(96)
	}
	return nil
}

func requireUnavailable(t testing.TB, err error) {
	t.Helper()
	if !errors.Is(err, ipc.ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func requireNoBytes(t testing.TB, f *fakeExecutor) {
	t.Helper()
	for i, r := range f.Records() {
		if r.total != 0 {
			t.Fatalf("connection %d: fake received %d bytes, want none", i, r.total)
		}
	}
}
