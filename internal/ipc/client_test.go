//go:build linux

package ipc_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

func contextFor() context.Context { return context.Background() }

// R5 (a)-(d), R6, R46, AC2: each refusal returns ErrUnavailable and the
// fake receives no byte. The symlink swapped in between the checks and
// connect() is covered by the peer check row: whatever answers at the path
// after the swap is refused unless its SO_PEERCRED uid is the expected
// one, which is exactly the "peer uid mismatch" case.
func TestR5Refusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		setup func(t *testing.T) (dir string, f *fakeExecutor, owner, peer uint32)
	}{
		{"socket and directory owned by another uid", func(t *testing.T) (string, *fakeExecutor, uint32, uint32) {
			f := newFake(t, write(validStatusFrame(t)))
			return f.dir, f, selfUID + 1, selfUID
		}},
		{"socket path is a symlink", func(t *testing.T) (string, *fakeExecutor, uint32, uint32) {
			other := newFakeDir(t)
			f := newFakeIn(t, other, "real.sock", write(validStatusFrame(t)))
			dir := newFakeDir(t)
			if err := os.Symlink(filepath.Join(other, "real.sock"), filepath.Join(dir, ipc.AgentSocket)); err != nil {
				t.Fatal(err)
			}
			return dir, f, selfUID, selfUID
		}},
		{"socket directory is a symlink", func(t *testing.T) (string, *fakeExecutor, uint32, uint32) {
			f := newFake(t, write(validStatusFrame(t)))
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(f.dir, link); err != nil {
				t.Fatal(err)
			}
			return link, f, selfUID, selfUID
		}},
		{"group-writable socket directory", func(t *testing.T) (string, *fakeExecutor, uint32, uint32) {
			f := newFake(t, write(validStatusFrame(t)))
			if err := os.Chmod(f.dir, 0o770); err != nil { //nolint:gosec // the attack under test
				t.Fatal(err)
			}
			return f.dir, f, selfUID, selfUID
		}},
		{"socket name is a regular file", func(t *testing.T) (string, *fakeExecutor, uint32, uint32) {
			dir := newFakeDir(t)
			if err := os.WriteFile(filepath.Join(dir, ipc.AgentSocket), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			return dir, nil, selfUID, selfUID
		}},
		{"peer uid mismatch (also the swapped-symlink case)", func(t *testing.T) (string, *fakeExecutor, uint32, uint32) {
			f := newFake(t, write(validStatusFrame(t)))
			return f.dir, f, selfUID, selfUID + 1
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir, f, owner, peer := tc.setup(t)
			c := ipc.NewForTest(t, ipc.Config{Dir: dir}, owner, peer)
			c.SetTimeouts(time.Second, time.Second, time.Second, time.Second)
			_, err := c.Status(contextFor(), nil)
			requireUnavailable(t, err)
			if f != nil {
				requireNoBytes(t, f)
			}
		})
	}
}

// R5 (c), AC2: the client connects through /proc/self/fd/<dirfd>/<name>.
func TestR5ConnectPathIsProcSelfFD(t *testing.T) {
	t.Parallel()
	f := newFake(t, write(validStatusFrame(t)))
	c := client(t, f.dir)
	var paths []string
	c.SetOnDial(func(p string) { paths = append(paths, p) })
	if _, err := c.Status(contextFor(), nil); err != nil {
		t.Fatalf("Status: %v", err)
	}
	re := regexp.MustCompile(`^/proc/self/fd/[0-9]+/agent\.sock$`)
	if len(paths) != 1 || !re.MatchString(paths[0]) {
		t.Fatalf("connect paths = %q, want one /proc/self/fd/<n>/agent.sock", paths)
	}
}

// R15, §4.1: a reply header that breaks a reply rule is no reply.
func TestR15ReplyHeader(t *testing.T) {
	t.Parallel()
	good := statusSignedPayload(t, testKeyID)
	n := uint32(len(good)) //nolint:gosec // a few hundred bytes
	cases := []struct {
		name  string
		typ   ipc.Type
		reply step
		ok    bool
	}{
		{"wrong version", ipc.TypeStatus, write(append(header(2, 0x81, 0, n), good...)), false},
		{"non-zero reserved", ipc.TypeStatus, write(append(header(1, 0x81, 1, n), good...)), false},
		{"execute reply type to STATUS", ipc.TypeStatus, write(frame(0x82, executePayload(t, testKeyID))), false},
		{"truncated payload", ipc.TypeStatus, write(validStatusFrame(t)[:8+len(good)/2]), false},
		{"extra bytes after payload are ignored", ipc.TypeStatus, write(append(validStatusFrame(t), 0xde, 0xad, 0xbe, 0xef)), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, tc.reply)
			r, err := call(client(t, f.dir), tc.typ, requestFor(tc.typ))
			if tc.ok {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
				doc := marshal(t, signedDoc(testKeyID, "warden/v1/executor-status", opaqueBody))
				if r.Type != 0x81 || !bytes.Equal(r.Signed, doc) {
					t.Fatalf("reply = %+v, want the signed status", r)
				}
				return
			}
			requireUnavailable(t, err)
		})
	}
}

// R15: length > MAX_REPLY_BYTES is refused from the header alone; the
// client must not wait for a payload that never comes.
func TestR15ReplyLengthOverMaxNotRead(t *testing.T) {
	t.Parallel()
	f := newFake(t, stallAfter(header(1, 0x81, 0, ipc.MaxReplyBytes+1)))
	c := ipc.NewForTest(t, ipc.Config{Dir: f.dir}, selfUID, selfUID)
	c.SetTimeouts(time.Second, 10*time.Second, 10*time.Second, 10*time.Second)
	start := time.Now()
	_, err := c.Status(contextFor(), nil)
	requireUnavailable(t, err)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %v: the client waited for the payload instead of refusing the header", d)
	}
}

// R15, §4.5, action-envelope R13: payloads that fail the strict decoder
// or the field rules are no reply.
func TestR15ReplyPayload(t *testing.T) {
	t.Parallel()
	sig := signedDoc(testKeyID, "warden/v1/executor-status", opaqueBody).Signature
	docOK := rawSignedDoc(rawField{1, testKeyID}, rawField{2, opaqueBody}, rawField{3, sig})
	unknown := append(statusSignedPayload(t, testKeyID), protowire.AppendVarint(protowire.AppendTag(nil, 9, protowire.VarintType), 1)...)
	dupBody := append(lenField(2, opaqueBody), lenField(2, opaqueBody)...)
	both := append(lenField(1, docOK), lenField(2, opaqueBody)...)
	cases := []struct {
		name  string
		typ   ipc.Type
		reply []byte
	}{
		{"unknown field", ipc.TypeStatus, frame(0x81, unknown)},
		{"duplicated field", ipc.TypeStatus, frame(0x81, dupBody)},
		{"both signed and unsigned_body", ipc.TypeStatus, frame(0x81, both)},
		{"neither signed nor unsigned_body", ipc.TypeStatus, frame(0x81, nil)},
		{"execute reply without signed_result", ipc.TypeExecute, frame(0x82, marshal(t, &wardenv1.ExecuteReply{PrimitiveResult: &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED}}))},
		{"key_id 31 bytes", ipc.TypeStatus, frame(0x81, lenField(1, rawSignedDoc(rawField{1, testKeyID[:31]}, rawField{2, opaqueBody}, rawField{3, sig})))},
		{"signature 63 bytes", ipc.TypeStatus, frame(0x81, lenField(1, rawSignedDoc(rawField{1, testKeyID}, rawField{2, opaqueBody}, rawField{3, sig[:63]})))},
		{"refusal empty (UNSPECIFIED)", ipc.TypeStatus, frame(ipc.ReplyRefusal, nil)},
		{"refusal undeclared enum value", ipc.TypeExecute, frame(ipc.ReplyRefusal, []byte{0x08, 0x63})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(tc.reply))
			_, err := call(client(t, f.dir), tc.typ, requestFor(tc.typ))
			requireUnavailable(t, err)
		})
	}
}

// §4.3: a valid refusal is a reply, not an error; it carries no signed
// or unsigned bytes.
func TestValidRefusal(t *testing.T) {
	t.Parallel()
	cases := []struct {
		typ  ipc.Type
		code wardenv1.IpcRefusalCode
	}{
		{ipc.TypeExecute, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY},
	}
	for _, tc := range cases {
		t.Run(tc.code.String(), func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(refusalFrame(t, tc.code)))
			r, err := call(client(t, f.dir), tc.typ, requestFor(tc.typ))
			if err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if r.Type != ipc.ReplyRefusal || r.Refusal != tc.code || r.Signed != nil || r.UnsignedBody != nil || r.PrimitiveResult != nil {
				t.Fatalf("reply = %+v, want only refusal %v", r, tc.code)
			}
		})
	}
}

// R5a: with the binding key set, a signed reply under another key_id is
// no reply; unsigned bodies and unbound clients are unaffected.
func TestR5aBindingKey(t *testing.T) {
	t.Parallel()
	otherKeyID := bytes.Repeat([]byte{0x99}, ipc.KeyIDBytes)
	cases := []struct {
		name    string
		binding []byte
		typ     ipc.Type
		reply   []byte
		ok      bool
	}{
		{"status key_id matches binding", testPub, ipc.TypeStatus, frame(0x81, statusSignedPayload(t, testKeyID)), true},
		{"status key_id differs", testPub, ipc.TypeStatus, frame(0x81, statusSignedPayload(t, otherKeyID)), false},
		{"execute key_id differs", testPub, ipc.TypeExecute, frame(0x82, executePayload(t, otherKeyID)), false},
		{"unsigned body with binding", testPub, ipc.TypeStatus, frame(0x81, statusUnsignedPayload(t)), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(tc.reply))
			c := ipc.NewForTest(t, ipc.Config{Dir: f.dir, BindingKey: tc.binding}, selfUID, selfUID)
			c.SetTimeouts(time.Second, time.Second, time.Second, time.Second)
			_, err := call(c, tc.typ, requestFor(tc.typ))
			if tc.ok && err != nil {
				t.Fatalf("err = %v, want nil", err)
			}
			if !tc.ok {
				requireUnavailable(t, err)
			}
		})
	}
}

// R5a: a binding key that is not a 32-byte Ed25519 public key is refused.
func TestNewRefusesBadBindingKey(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 31} {
		if c, err := ipc.New(ipc.Config{BindingKey: make([]byte, n)}); err == nil || c != nil {
			t.Errorf("New with %d-byte BindingKey: (%v, %v), want (nil, error)", n, c, err)
		}
	}
}

// R38, AC21: the reply bytes are exactly what the executor sent.
func TestR38BytesUnchanged(t *testing.T) {
	t.Parallel()
	statusDoc := marshal(t, signedDoc(testKeyID, "warden/v1/executor-status", opaqueBody))
	execDoc := marshal(t, signedDoc(testKeyID, "warden/v1/executor-result", resultBody(t)))
	prim := marshal(t, &wardenv1.PrimitiveResult{Status: wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED, StartedAt: 1, FinishedAt: 2})
	cases := []struct {
		name                    string
		typ                     ipc.Type
		reply                   []byte
		signed, unsigned, primR []byte
	}{
		{"status signed", ipc.TypeStatus, frame(0x81, lenField(1, statusDoc)), statusDoc, nil, nil},
		{"status unsigned", ipc.TypeStatus, frame(0x81, lenField(2, opaqueBody)), nil, opaqueBody, nil},
		{"execute with primitive result", ipc.TypeExecute, frame(0x82, append(lenField(1, execDoc), lenField(2, prim)...)), execDoc, nil, prim},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(tc.reply))
			r, err := call(client(t, f.dir), tc.typ, requestFor(tc.typ))
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if r.Type != byte(tc.typ)+0x80 || r.Refusal != 0 {
				t.Fatalf("type %#x refusal %v", r.Type, r.Refusal)
			}
			if !bytes.Equal(r.Signed, tc.signed) || !bytes.Equal(r.UnsignedBody, tc.unsigned) || !bytes.Equal(r.PrimitiveResult, tc.primR) {
				t.Fatalf("reply bytes changed:\n signed %x\n want   %x\n unsigned %x\n want     %x\n prim %x\n want %x",
					r.Signed, tc.signed, r.UnsignedBody, tc.unsigned, r.PrimitiveResult, tc.primR)
			}
		})
	}
}

// R11, §4.1, §4.2: the request frame is version 1, the type, reserved 0,
// big-endian length, then the payload unchanged.
func TestRequestFrame(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		typ     ipc.Type
		payload []byte
		reply   []byte
	}{
		{"status without challenge", ipc.TypeStatus, nil, validStatusFrame(t)},
		{"execute at MaxEnvelopeBytes", ipc.TypeExecute, fakeEnvelope(ipc.MaxEnvelopeBytes), validExecuteFrame(t)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(tc.reply))
			if _, err := call(client(t, f.dir), tc.typ, tc.payload); err != nil {
				t.Fatalf("err = %v", err)
			}
			recs := f.Records()
			if len(recs) != 1 {
				t.Fatalf("%d connections, want 1", len(recs))
			}
			want := header(1, byte(tc.typ), 0, uint32(len(tc.payload))) //nolint:gosec // bounded above
			if !bytes.Equal(recs[0].header, want) || !bytes.Equal(recs[0].payload, tc.payload) {
				t.Fatalf("header %x, want %x; payload equal %v", recs[0].header, want, bytes.Equal(recs[0].payload, tc.payload))
			}
		})
	}
}

// R12, §4.2: a request outside its limits is ErrRequest and nothing is
// sent.
func TestRequestLimits(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		typ     ipc.Type
		payload []byte
	}{
		{"status challenge 31 bytes", ipc.TypeStatus, make([]byte, 31)},
		{"execute empty", ipc.TypeExecute, nil},
		{"execute over MaxEnvelopeBytes", ipc.TypeExecute, fakeEnvelope(ipc.MaxEnvelopeBytes + 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, write(validStatusFrame(t)))
			_, err := call(client(t, f.dir), tc.typ, tc.payload)
			if !errors.Is(err, ipc.ErrRequest) {
				t.Fatalf("err = %v, want ErrRequest", err)
			}
			if n := len(f.Records()); n != 0 {
				t.Fatalf("%d connections, want none", n)
			}
		})
	}
}

// §7, R46: each request type has its own reply timeout; a refused or
// missing socket is unavailable.
func TestTimeoutsAndConnectFailures(t *testing.T) {
	t.Parallel()
	const short, long = 200 * time.Millisecond, time.Hour
	cases := []struct {
		name                   string
		typ                    ipc.Type
		status, trust, execute time.Duration
	}{
		{"status timeout", ipc.TypeStatus, short, long, long},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFake(t, stallAfter(nil))
			c := ipc.NewForTest(t, ipc.Config{Dir: f.dir}, selfUID, selfUID)
			c.SetTimeouts(time.Second, tc.status, tc.trust, tc.execute)
			start := time.Now()
			_, err := call(c, tc.typ, requestFor(tc.typ))
			requireUnavailable(t, err)
			if d := time.Since(start); d > 3*time.Second {
				t.Fatalf("took %v, want about %v", d, short)
			}
		})
	}
	t.Run("stale socket, connection refused", func(t *testing.T) {
		t.Parallel()
		dir := newFakeDir(t)
		_ = listenAt(t, dir, ipc.AgentSocket).Close() // file stays, nobody listens
		_, err := client(t, dir).Status(contextFor(), nil)
		requireUnavailable(t, err)
	})
}

// R47: one EXECUTE at a time, even from concurrent callers.
func TestExecuteOneAtATime(t *testing.T) {
	t.Parallel()
	f := newFake(t, delayed(validExecuteFrame(t), 100*time.Millisecond))
	c := client(t, f.dir)
	errs := make(chan error, 2)
	for range 2 {
		go func() { _, err := c.Execute(contextFor(), fakeEnvelope(64)); errs <- err }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("Execute: %v", err)
		}
	}
	if n := f.maxConcurrent(); n != 1 {
		t.Fatalf("executor saw %d EXECUTE requests at once, want 1", n)
	}
}

// R47: a caller waiting for the EXECUTE slot gives up when its context
// ends, instead of waiting out the request in flight.
func TestExecuteSlotHonoursContext(t *testing.T) {
	t.Parallel()
	f := newFake(t, delayed(validExecuteFrame(t), 500*time.Millisecond))
	c := client(t, f.dir)
	done := make(chan error, 1)
	go func() { _, err := c.Execute(contextFor(), fakeEnvelope(64)); done <- err }()
	time.Sleep(100 * time.Millisecond) // the first request holds the slot
	ctx, cancel := context.WithTimeout(contextFor(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.Execute(ctx, fakeEnvelope(64)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second Execute = %v, want the context's error", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("first Execute: %v", err)
	}
}
