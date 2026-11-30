//go:build wardentest

package ipcserver

import (
	"encoding/binary"
	"math"
	"testing"
	"time"
)

// FuzzHeader sends arbitrary header bytes and payload to a running server.
// The server must never panic or hang, and every reply must satisfy the
// §4.1 reply rules: version 1, reserved 0, type request|0x80 or 0xFF,
// length at most MAX_REPLY_BYTES and exactly that many payload bytes.
// A complete header that breaks a request rule must be refused
// FRAME_INVALID; fewer than 8 header bytes must get no reply.
func FuzzHeader(f *testing.F) {
	c := defaultCfg()
	c.header, c.payload = 200*time.Millisecond, 200*time.Millisecond
	x := start(f, c)

	seeds := [][2][]byte{
		{frame(tStatus, nil), nil},
		{hdr(1, tStatus, 0, 32), make([]byte, 32)},
		{hdr(1, tStatus, 0, 33), make([]byte, 33)},
		{hdr(2, tStatus, 0, 0), nil},
		{hdr(1, tStatus, 1, 0), nil},
		{hdr(1, 0, 0, 0), nil},
		{hdr(1, 8, 0, 0), nil},
		{hdr(1, 0x80, 0, 0), nil},
		{hdr(1, 0xFF, 0, 0), nil},
		{hdr(1, tExecute, 0, 0), nil},
		{hdr(1, tExecute, 0, 16384), []byte("FAKE")},
		{hdr(1, tExecute, 0, 16385), nil},
		{hdr(1, tExecute, 0, math.MaxUint32), nil},
		{hdr(1, tKeyset, 0, 4097), nil},
		{hdr(1, tCatalog, 0, 262145), nil},
		{hdr(1, tManifst, 0, 32769), nil},
		{hdr(1, tCA, 0, 16385), nil},
		{hdr(1, tKeyMin, 0, 8), nil},
		{hdr(1, tKeyMin, 0, 4105), nil},
		{frame(tCA, []byte("FAKE-PEM")), []byte("trailing")},
		{hdr(1, tStatus, 0, 0)[:5], nil},
		{nil, nil},
		{[]byte(";|&&$(reboot)`id`\n--config=/tmp/x"), nil},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1], false)
		f.Add(s[0], s[1], true)
	}
	f.Fuzz(func(t *testing.T, head, payload []byte, toRoot bool) {
		if len(head) > 8 {
			head = head[:8]
		}
		if len(payload) > 4096 {
			payload = payload[:4096]
		}
		x.clock.Advance(time.Hour) // refill buckets so most inputs reach later checks
		path := x.agentPath
		if toRoot {
			path = x.rootPath
		}
		send := func() []byte {
			cl, err := dial(path)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer cl.close()
			cl.write(head)
			if len(head) == 8 {
				cl.write(payload)
			}
			cl.closeWrite()
			got, closed := cl.readAll(3 * time.Second)
			if !closed {
				t.Fatalf("server neither replied and closed nor closed (%d bytes)", len(got))
			}
			return got
		}
		got := send()
		// A zero-byte close may be the previous iteration's slot not yet
		// released (R27 over-cap close); retry a few times.
		for i := 0; len(got) == 0 && len(head) == 8 && i < 5; i++ {
			time.Sleep(20 * time.Millisecond)
			got = send()
		}
		if len(head) < 8 {
			wantNothing(t, got)
			return
		}
		ty := Type(head[1])
		// M2 closed set: STATUS, EXECUTE, INSTALL_MANIFEST only (R8 as
		// amended by warden #101).
		badHeader := head[0] != 1 || head[2] != 0 || head[3] != 0 || (ty != tStatus && ty != tExecute && ty != tManifst)
		if badHeader {
			wantRefusal(t, got, ty, codeFrame)
			return
		}
		if ty == tStatus {
			if n := binary.BigEndian.Uint32(head[4:8]); n != 0 && n != 32 {
				wantRefusal(t, got, ty, codeFrame)
				return
			}
		}
		if len(got) == 0 {
			return // short payload, handler error: no reply is allowed
		}
		r := parseReply(t, got, ty)
		if r.Type == ReplyRefusal {
			_ = refusalCode(t, r)
		}
	})
}
