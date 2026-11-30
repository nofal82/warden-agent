//go:build wardentest

package ipcserver

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

// Tests are clients of the executor's own Unix sockets only. They use raw
// AF_UNIX sockets from x/sys/unix rather than the net package, which the
// executor lint rules deny under internal/executor/.

const (
	tStatus  Type = 0x01
	tExecute Type = 0x02
	tManifst Type = 0x05

	// Raw type bytes removed from the M2 closed set (executor-ipc R8 as
	// amended by warden #101): answered FRAME_INVALID like any unknown type.
	tKeyset  Type = 0x03
	tCatalog Type = 0x04
	tCA      Type = 0x06
	tKeyMin  Type = 0x07

	maxReply = 49152
)

func ownUID() uint32 {
	u := os.Getuid()
	if u < 0 || u > math.MaxUint32 {
		panic("uid out of range")
	}
	return uint32(u)
}

func ownGID() uint32 {
	g := os.Getgid()
	if g < 0 || g > math.MaxUint32 {
		panic("gid out of range")
	}
	return uint32(g)
}

func ownPID() int32 {
	p := os.Getpid()
	if p < 0 || p > math.MaxInt32 {
		panic("pid out of range")
	}
	return int32(p)
}

// u32 converts a test length; lengths come from the test tables.
func u32(n int) uint32 {
	if n < 0 || n > math.MaxUint32 {
		panic("length out of range")
	}
	return uint32(n)
}

// foreignGID returns a gid this process is not a member of, so a chown to
// it is refused for an unprivileged test.
func foreignGID(t testing.TB) uint32 {
	t.Helper()
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	member := map[int]bool{os.Getgid(): true}
	for _, g := range groups {
		member[g] = true
	}
	for g := 64999; g > 60000; g-- {
		if !member[g] {
			return uint32(g)
		}
	}
	t.Skip("no foreign gid found")
	return 0
}

func skipIfRoot(t testing.TB) {
	t.Helper()
	if os.Getuid() == 0 {
		t.Skip("ownership refusals cannot be observed as root")
	}
}

// chmodDir sets a test directory's mode; modes come from the callers.
func chmodDir(path string, mode os.FileMode) error { return os.Chmod(path, mode) }

// --- fake clock ---

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// --- fake handler ---

type earlyCall struct {
	Peer   Peer
	Type   Type
	Why    Early
	Length uint32
}

type fakeHandler struct {
	mu             sync.Mutex
	keyUnavailable bool
	slotHeld       bool // held by someone outside this handler
	inExec         bool
	acquires       int
	releases       int
	doubleRelease  int
	earlyN         []earlyCall
	dispatches     []Request
	block          map[Type]chan struct{}
	started        chan Request
	dispatchErr    error
	earlyErr       error
	replySize      int // > 0: Dispatch returns this many bytes
}

func newHandler() *fakeHandler {
	return &fakeHandler{block: map[Type]chan struct{}{}, started: make(chan Request, 512)}
}

func (h *fakeHandler) ResultKeyAvailable() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.keyUnavailable
}

func (h *fakeHandler) AcquireExecute() (func(), bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.acquires++
	if h.slotHeld || h.inExec {
		return nil, false
	}
	h.inExec = true
	called := false
	return func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if called {
			h.doubleRelease++
			return
		}
		called = true
		h.releases++
		h.inExec = false
	}, true
}

func earlyPayload(t Type, why Early) []byte { return []byte{0xE0, byte(t), byte(why)} }

func (h *fakeHandler) Early(peer Peer, t Type, why Early, length uint32) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.earlyN = append(h.earlyN, earlyCall{peer, t, why, length})
	if h.earlyErr != nil {
		return nil, h.earlyErr
	}
	return earlyPayload(t, why), nil
}

func dispatchPayload(t Type) []byte { return []byte{0xD0, byte(t)} }

func (h *fakeHandler) Dispatch(_ context.Context, r Request) ([]byte, error) {
	h.mu.Lock()
	cp := r
	cp.Payload = bytes.Clone(r.Payload)
	h.dispatches = append(h.dispatches, cp)
	ch := h.block[r.Type]
	err := h.dispatchErr
	size := h.replySize
	h.mu.Unlock()
	select {
	case h.started <- cp:
	default:
	}
	if ch != nil {
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
		}
	}
	if err != nil {
		return nil, err
	}
	if size > 0 {
		return bytes.Repeat([]byte{0xAB}, size), nil
	}
	return dispatchPayload(r.Type), nil
}

func (h *fakeHandler) setBlock(t Type) chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	ch := make(chan struct{})
	h.block[t] = ch
	return ch
}

type counts struct {
	acquires, releases, doubleRelease, earlyN, dispatches int
}

func (h *fakeHandler) counts() counts {
	h.mu.Lock()
	defer h.mu.Unlock()
	return counts{h.acquires, h.releases, h.doubleRelease, len(h.earlyN), len(h.dispatches)}
}

func (h *fakeHandler) earlyCalls() []earlyCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]earlyCall(nil), h.earlyN...)
}

func (h *fakeHandler) dispatchCalls() []Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]Request(nil), h.dispatches...)
}

// --- server harness ---

type cfg struct {
	agentUID, socketGID, rootUID, rootGID uint32
	agentEnabled                          bool
	header, payload, write                time.Duration
	production                            bool // use NewOptions without ForTest
}

func defaultCfg() cfg {
	return cfg{
		agentUID: ownUID(), socketGID: ownGID(), rootUID: ownUID(), rootGID: ownGID(),
		agentEnabled: true,
		header:       300 * time.Millisecond,
		payload:      300 * time.Millisecond,
		write:        2 * time.Second,
	}
}

type harness struct {
	t                   testing.TB
	top, dir            string
	agentPath, rootPath string
	pol                 rootfile.Policy
	dirFile             *os.File
	clock               *fakeClock
	h                   *fakeHandler
	srv                 *Server
	cancel              context.CancelFunc
	done                chan error
}

// sockTree builds a short top directory (sun_path is 108 bytes) holding
// run/ at mode 0750, owned by the test user, and opens it as the executor
// does after PrepareSocketDir.
func sockTree(t testing.TB) *harness {
	t.Helper()
	top, err := os.MkdirTemp("", "ipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(top) })
	if err := chmodDir(top, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(top, "run")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := chmodDir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	pol := rootfile.ForTest(ownUID(), top)
	d, err := pol.OpenDir(dir)
	if err != nil {
		t.Fatalf("OpenDir: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return &harness{
		t: t, top: top, dir: dir, pol: pol, dirFile: d,
		agentPath: filepath.Join(dir, "agent.sock"),
		rootPath:  filepath.Join(dir, "root.sock"),
		clock:     newClock(),
		h:         newHandler(),
	}
}

func (x *harness) options(c cfg) Options {
	o := NewOptions(c.agentUID, c.socketGID, c.agentEnabled)
	if c.production {
		return o
	}
	return o.ForTest(c.rootUID, c.rootGID, c.header, c.payload, c.write, x.clock.Now)
}

func (x *harness) listen(c cfg) (*Server, error) {
	return Listen(x.pol, x.dirFile, x.dir, x.options(c))
}

// serve starts Serve and registers a cleanup that stops it.
func (x *harness) serve() {
	t := x.t
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	x.cancel = cancel
	x.done = make(chan error, 1)
	go func() { x.done <- x.srv.Serve(ctx, x.h) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-x.done:
		case <-time.After(10 * time.Second):
			t.Errorf("Serve did not return after stop")
		}
	})
}

// start listens with c and serves; both sockets must be served when
// enabled.
func start(t testing.TB, c cfg) *harness {
	t.Helper()
	x := sockTree(t)
	return x.startWith(c)
}

func (x *harness) startWith(c cfg) *harness {
	t := x.t
	t.Helper()
	srv, err := x.listen(c)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	x.srv = srv
	a, r := srv.Serving()
	if a != c.agentEnabled || !r {
		t.Fatalf("Serving() = %v, %v; want %v, true", a, r, c.agentEnabled)
	}
	x.serve()
	return x
}

func (x *harness) stop() {
	x.cancel()
}

func (x *harness) waitDone(d time.Duration) (error, bool) {
	select {
	case err := <-x.done:
		x.done <- err // let the cleanup see it too
		return err, true
	case <-time.After(d):
		return nil, false
	}
}

// --- client ---

type client struct {
	f  *os.File
	fd int
}

func dial(path string) (*client, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &client{f: os.NewFile(uintptr(fd), "ipc-client"), fd: fd}, nil
}

func mustDial(t testing.TB, path string) *client {
	t.Helper()
	c, err := dial(path)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	t.Cleanup(func() { _ = c.f.Close() })
	return c
}

// write ignores errors: the server may legitimately close early.
func (c *client) write(b []byte) {
	_ = c.f.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.f.Write(b)
}

func (c *client) closeWrite() { _ = unix.Shutdown(c.fd, unix.SHUT_WR) }

func (c *client) close() { _ = c.f.Close() }

// readAll returns every byte the server sends until it closes. closed is
// false when the server did not close within d.
func (c *client) readAll(d time.Duration) (got []byte, closed bool) {
	_ = c.f.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 64*1024)
	for {
		n, err := c.f.Read(buf)
		got = append(got, buf[:n]...)
		if err == nil {
			continue
		}
		// A close with unread request bytes reaches the client as
		// ECONNRESET after the reply bytes: still a clean close.
		if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
			return got, true
		}
		return got, false
	}
}

func hdr(version byte, t Type, reserved uint16, length uint32) []byte {
	b := make([]byte, 8)
	b[0] = version
	b[1] = byte(t)
	binary.BigEndian.PutUint16(b[2:4], reserved)
	binary.BigEndian.PutUint32(b[4:8], length)
	return b
}

func frame(t Type, payload []byte) []byte {
	return append(hdr(1, t, 0, u32(len(payload))), payload...)
}

// exchangeOnce dials, sends b and returns what the server sent before
// closing. Use it where no reply is expected.
func exchangeOnce(t testing.TB, path string, b []byte) []byte {
	t.Helper()
	c := mustDial(t, path)
	c.write(b)
	got, closed := c.readAll(5 * time.Second)
	c.close()
	if !closed {
		t.Fatalf("server did not close the connection (got %d bytes)", len(got))
	}
	return got
}

// exchange is exchangeOnce for requests that expect a reply. A connection
// closed with no byte is retried a few times: the server may not yet have
// released the previous connection's slot when the client already saw its
// close, and an over-cap close (R27) consumes no token and runs nothing.
func exchange(t testing.TB, path string, b []byte) []byte {
	t.Helper()
	var got []byte
	for range 5 {
		if got = exchangeOnce(t, path, b); len(got) > 0 {
			return got
		}
		time.Sleep(20 * time.Millisecond)
	}
	return got
}

type reply struct {
	Type    byte
	Payload []byte
}

// parseReply checks the §4.1 reply rules and that exactly one frame came.
func parseReply(t testing.TB, b []byte, req Type) reply {
	t.Helper()
	if len(b) < 8 {
		t.Fatalf("reply of %d bytes, want a full header", len(b))
	}
	if b[0] != 1 {
		t.Fatalf("reply version %d, want 1", b[0])
	}
	if b[2] != 0 || b[3] != 0 {
		t.Fatalf("reply reserved %x, want 0000", b[2:4])
	}
	if b[1] != byte(req)|0x80 && b[1] != ReplyRefusal {
		t.Fatalf("reply type %#x for request %#x", b[1], byte(req))
	}
	n := binary.BigEndian.Uint32(b[4:8])
	if n > maxReply {
		t.Fatalf("reply length %d over MAX_REPLY_BYTES", n)
	}
	if int64(len(b)-8) != int64(n) {
		t.Fatalf("reply declares %d payload bytes, %d sent (exactly one frame, R7/R11)", n, len(b)-8)
	}
	return reply{Type: b[1], Payload: b[8:]}
}

func refusalCode(t testing.TB, r reply) wardenv1.IpcRefusalCode {
	t.Helper()
	if r.Type != ReplyRefusal {
		t.Fatalf("reply type %#x, want refusal 0xFF", r.Type)
	}
	if len(r.Payload) > 16 {
		t.Fatalf("refusal payload %d bytes, want at most 16", len(r.Payload))
	}
	var m wardenv1.IpcRefusal
	if err := proto.Unmarshal(r.Payload, &m); err != nil {
		t.Fatalf("refusal payload: %v", err)
	}
	if m.GetCode() == wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_UNSPECIFIED {
		t.Fatal("refusal code UNSPECIFIED")
	}
	return m.GetCode()
}

func wantRefusal(t testing.TB, b []byte, req Type, code wardenv1.IpcRefusalCode) {
	t.Helper()
	if got := refusalCode(t, parseReply(t, b, req)); got != code {
		t.Fatalf("refusal %v, want %v", got, code)
	}
}

func wantEarly(t testing.TB, b []byte, req Type, why Early) {
	t.Helper()
	r := parseReply(t, b, req)
	if r.Type != byte(req)|0x80 {
		if r.Type == ReplyRefusal {
			t.Fatalf("got refusal %v, want early signed reply %v", refusalCode(t, r), why)
		}
		t.Fatalf("reply type %#x", r.Type)
	}
	if !bytes.Equal(r.Payload, earlyPayload(req, why)) {
		t.Fatalf("early payload %x, want %x", r.Payload, earlyPayload(req, why))
	}
}

func wantDispatched(t testing.TB, b []byte, req Type) {
	t.Helper()
	r := parseReply(t, b, req)
	if r.Type != byte(req)|0x80 {
		if r.Type == ReplyRefusal {
			t.Fatalf("got refusal %v, want dispatch reply", refusalCode(t, r))
		}
		t.Fatalf("reply type %#x", r.Type)
	}
	if !bytes.Equal(r.Payload, dispatchPayload(req)) {
		t.Fatalf("payload %x, want dispatch reply %x", r.Payload, dispatchPayload(req))
	}
}

func wantNothing(t testing.TB, b []byte) {
	t.Helper()
	if len(b) != 0 {
		t.Fatalf("server wrote %d bytes, want none", len(b))
	}
}

func eventually(t testing.TB, d time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitStarted(t testing.TB, h *fakeHandler, n int) []Request {
	t.Helper()
	var got []Request
	for range n {
		select {
		case r := <-h.started:
			got = append(got, r)
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d dispatches started", len(got), n)
		}
	}
	return got
}

// --- log capture ---

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuffer) Reset() {
	s.mu.Lock()
	s.b.Reset()
	s.mu.Unlock()
}

// captureLogs sends slog's default logger to a buffer for this test.
// Tests that use it never run in parallel.
func captureLogs(t testing.TB) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}
