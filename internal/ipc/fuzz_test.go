//go:build linux

package ipc_test

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// FuzzReply (AC26, R15): arbitrary bytes as the executor's whole reply to
// each request type never panic, and an accepted reply obeys §4.1 and
// §4.5: right header, exactly one of refusal / reply bytes, and reply
// bytes taken unchanged from the payload (R38).
func FuzzReply(f *testing.F) {
	for _, s := range [][]byte{
		validStatusFrame(f),
		frame(0x81, statusUnsignedPayload(f)),
		validExecuteFrame(f),
		validTrustFrame(f),
		refusalFrame(f, wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY),
		frame(ipc.ReplyRefusal, nil),
		frame(ipc.ReplyRefusal, []byte{0x08, 0x63}),
		header(1, 0x81, 0, ipc.MaxReplyBytes+1),
		header(2, 0x81, 0, 0),
		header(1, 0x81, 1, 0),
		validStatusFrame(f)[:5],
		{},
	} {
		for typ := range uint8(3) {
			f.Add(typ, s)
		}
	}
	fake := newFake(f, closeNoReply())
	c := client(f, fake.dir)
	c.SetTimeouts(time.Second, 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond)
	types := []ipc.Type{ipc.TypeStatus, ipc.TypeExecute, ipc.TypeInstallManifest}

	f.Fuzz(func(t *testing.T, sel uint8, raw []byte) {
		typ := types[int(sel)%len(types)]
		fake.script(write(raw))
		r, err := call(c, typ, requestFor(typ))
		if err != nil {
			return
		}
		if len(raw) < 8 || raw[0] != 1 || raw[2] != 0 || raw[3] != 0 {
			t.Fatalf("accepted a reply with a bad header: %x", raw[:min(8, len(raw))])
		}
		n := binary.BigEndian.Uint32(raw[4:8])
		if n > ipc.MaxReplyBytes || int(n) > len(raw)-8 || raw[1] != r.Type {
			t.Fatalf("accepted length %d of %d bytes, type %#x vs reply %#x", n, len(raw)-8, raw[1], r.Type)
		}
		payload := raw[8 : 8+n]
		switch r.Type {
		case ipc.ReplyRefusal:
			if r.Refusal < 1 || r.Refusal > 6 || r.Signed != nil || r.UnsignedBody != nil || r.PrimitiveResult != nil || n > 16 {
				t.Fatalf("bad refusal accepted: %+v", r)
			}
		case byte(typ) + 0x80:
			if r.Refusal != 0 || (len(r.Signed) == 0) == (len(r.UnsignedBody) == 0) {
				t.Fatalf("reply must carry exactly one of signed / unsigned_body: %+v", r)
			}
			if typ == ipc.TypeExecute && (len(r.Signed) == 0 || r.UnsignedBody != nil) {
				t.Fatalf("execute reply without signed_result: %+v", r)
			}
			if typ != ipc.TypeExecute && r.PrimitiveResult != nil {
				t.Fatalf("primitive_result on a non-EXECUTE reply: %+v", r)
			}
			for _, b := range [][]byte{r.Signed, r.UnsignedBody, r.PrimitiveResult} {
				if len(b) > 0 && !bytes.Contains(payload, b) {
					t.Fatal("reply bytes are not taken from the payload unchanged")
				}
			}
		default:
			t.Fatalf("accepted reply type %#x to request %#x", r.Type, typ)
		}
	})
}
