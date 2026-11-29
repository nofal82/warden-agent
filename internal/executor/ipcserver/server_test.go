//go:build wardentest

package ipcserver

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

const (
	codeFrame    = wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_FRAME_INVALID
	codePeer     = wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_PEER_NOT_ALLOWED
	codeThrottle = wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED
	codeStop     = wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN
	codeBusy     = wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY
	codeNoKey    = wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_RESULT_KEY_UNAVAILABLE
)

func TestConstants(t *testing.T) {
	if PeerAgent != 1 || PeerRoot != 2 {
		t.Fatalf("Peer values %d %d", PeerAgent, PeerRoot)
	}
	want := map[Type]byte{TypeStatus: 1, TypeExecute: 2, TypeInstallKeyset: 3, TypeInstallCatalog: 4,
		TypeInstallManifest: 5, TypeInstallCA: 6, TypeInstallKeysetWithMinimum: 7}
	for ty, v := range want {
		if byte(ty) != v {
			t.Fatalf("type %v = %#x, want %#x", ty, byte(ty), v)
		}
	}
	if ReplyRefusal != 0xFF {
		t.Fatalf("ReplyRefusal %#x", ReplyRefusal)
	}
}

// --- R4 peer check ---

func TestPeerRefused(t *testing.T) {
	marker := []byte("PAYLOAD-MARKER-R4")
	cases := []struct {
		name string
		mod  func(*cfg)
		root bool
	}{
		{"agent socket other uid", func(c *cfg) { c.agentUID = ownUID() + 1 }, false},
		{"root socket own uid when root uid differs", func(c *cfg) { c.rootUID = ownUID() + 1 }, true},
		{"agent socket uid 0 configured, caller not root", func(c *cfg) { c.agentUID = 0 }, false},
	}
	frames := map[string][]byte{
		"status":        frame(tStatus, nil),
		"execute":       frame(tExecute, marker),
		"keyset-min":    frame(tKeyMin, append(make([]byte, 8), marker...)),
		"bad version":   hdr(9, tStatus, 0, 0),
		"header only 4": hdr(1, tStatus, 0, 0)[:4],
	}
	for _, tc := range cases {
		for fname, fb := range frames {
			t.Run(tc.name+"/"+fname, func(t *testing.T) {
				if tc.name == "agent socket uid 0 configured, caller not root" {
					skipIfRoot(t)
				}
				logs := captureLogs(t)
				c := defaultCfg()
				tc.mod(&c)
				x := start(t, c)
				path := x.agentPath
				if tc.root {
					path = x.rootPath
				}
				wantNothing(t, exchangeOnce(t, path, fb))
				if n := x.h.counts(); n != (counts{}) {
					t.Fatalf("handler touched for refused peer: %+v", n)
				}
				if strings.Contains(logs.String(), string(marker)) {
					t.Fatal("payload bytes logged for refused peer (R48)")
				}
			})
		}
	}
}

// Refused peers are closed at once, before any header timeout.
func TestPeerRefusedPromptly(t *testing.T) {
	c := defaultCfg()
	c.agentUID = ownUID() + 1
	c.header = 3 * time.Second
	x := start(t, c)
	for range 20 {
		cl := mustDial(t, x.agentPath)
		got, closed := cl.readAll(time.Second)
		if !closed || len(got) != 0 {
			t.Fatalf("refused peer: closed=%v bytes=%d; want prompt close without a byte", closed, len(got))
		}
		cl.close()
	}
	// The root socket is still served while the agent socket refuses.
	wantDispatched(t, exchange(t, x.rootPath, frame(tStatus, nil)), tStatus)
}

// --- R16 header read ---

func TestHeaderIncompleteOrSlow(t *testing.T) {
	full := frame(tStatus, nil)
	for _, n := range []int{0, 1, 4, 7} {
		t.Run(fmt.Sprintf("eof after %d", n), func(t *testing.T) {
			x := start(t, defaultCfg())
			cl := mustDial(t, x.agentPath)
			cl.write(full[:n])
			cl.closeWrite()
			got, closed := cl.readAll(2 * time.Second)
			if !closed {
				t.Fatal("not closed")
			}
			wantNothing(t, got)
			if x.h.counts().dispatches != 0 {
				t.Fatal("dispatched without a header")
			}
		})
		t.Run(fmt.Sprintf("timeout after %d", n), func(t *testing.T) {
			x := start(t, defaultCfg())
			cl := mustDial(t, x.rootPath)
			cl.write(full[:n])
			began := time.Now()
			got, closed := cl.readAll(3 * time.Second)
			if !closed {
				t.Fatal("header timeout did not close the connection")
			}
			if time.Since(began) > 2*time.Second {
				t.Fatalf("closed after %v, header timeout is 300ms", time.Since(began))
			}
			wantNothing(t, got)
			if x.h.counts().dispatches != 0 {
				t.Fatal("dispatched without a header")
			}
		})
	}
	// Slow loris: the header timeout runs from accept, not per byte.
	t.Run("one byte per 80ms", func(t *testing.T) {
		x := start(t, defaultCfg())
		cl := mustDial(t, x.agentPath)
		for i := range full {
			cl.write(full[i : i+1])
			time.Sleep(80 * time.Millisecond)
		}
		got, closed := cl.readAll(2 * time.Second)
		if !closed {
			t.Fatal("not closed")
		}
		wantNothing(t, got)
		if x.h.counts().dispatches != 0 {
			t.Fatal("slow header was dispatched")
		}
	})
}

// --- FRAME_INVALID (§4.1, R8, R12 STATUS length) ---

func TestFrameInvalid(t *testing.T) {
	type fc struct {
		name string
		b    []byte
		req  Type
	}
	var cases []fc
	for _, v := range []byte{0, 2, 0x7F, 0xFF} {
		cases = append(cases, fc{fmt.Sprintf("version %#x", v), hdr(v, tStatus, 0, 0), tStatus})
	}
	for _, r := range []uint16{0x0001, 0x0100, 0x8000, 0xFFFF} {
		cases = append(cases, fc{fmt.Sprintf("reserved %#x", r), hdr(1, tStatus, r, 0), tStatus})
	}
	for _, ty := range []Type{0x00, 0x08, 0x09, 0x7F, 0x80, 0x81, 0x87, 0xFE, 0xFF} {
		cases = append(cases, fc{fmt.Sprintf("type %#x", byte(ty)), hdr(1, ty, 0, 0), ty})
		cases = append(cases, fc{fmt.Sprintf("type %#x huge length", byte(ty)), hdr(1, ty, 0, math.MaxUint32), ty})
	}
	for _, n := range []uint32{1, 8, 31, 33, 64, 16384, math.MaxUint32} {
		cases = append(cases, fc{fmt.Sprintf("status length %d", n), hdr(1, tStatus, 0, n), tStatus})
	}
	for _, sock := range []string{"agent", "root"} {
		for _, tc := range cases {
			t.Run(sock+"/"+tc.name, func(t *testing.T) {
				x := start(t, defaultCfg())
				path := x.agentPath
				if sock == "root" {
					path = x.rootPath
				}
				// Header only: the refusal must come without a payload read.
				got := exchange(t, path, tc.b)
				r := parseReply(t, got, tc.req)
				if c := refusalCode(t, r); c != codeFrame {
					t.Fatalf("got %v, want FRAME_INVALID", c)
				}
				if n := x.h.counts(); n.dispatches != 0 || n.earlyN != 0 || n.acquires != 0 {
					t.Fatalf("handler touched by invalid frame: %+v", n)
				}
			})
		}
	}
}

func TestStatusValidLengths(t *testing.T) {
	challenge := bytes.Repeat([]byte{0x5A}, 32)
	for _, sock := range []string{"agent", "root"} {
		for _, p := range [][]byte{nil, challenge} {
			x := start(t, defaultCfg())
			path, peer := x.agentPath, PeerAgent
			if sock == "root" {
				path, peer = x.rootPath, PeerRoot
			}
			wantDispatched(t, exchange(t, path, frame(tStatus, p)), tStatus)
			d := x.h.dispatchCalls()
			if len(d) != 1 {
				t.Fatalf("%d dispatches", len(d))
			}
			r := d[0]
			if r.Peer != peer || r.Type != tStatus || !bytes.Equal(r.Payload, p) || r.UID != ownUID() || r.PID != ownPID() {
				t.Fatalf("Dispatch got %+v", r)
			}
		}
	}
}

// --- R16 order ---

func exhaust(t *testing.T, path string, ty Type, n int) {
	t.Helper()
	for i := range n {
		got := exchange(t, path, hdr(1, ty, 0, 0))
		r := parseReply(t, got, ty)
		if r.Type == ReplyRefusal && refusalCode(t, r) == codeThrottle {
			t.Fatalf("throttled at request %d of burst %d", i+1, n)
		}
	}
}

func TestOrder(t *testing.T) {
	t.Run("frame invalid before throttle", func(t *testing.T) {
		x := start(t, defaultCfg())
		exhaust(t, x.agentPath, tStatus, 10)
		wantRefusal(t, exchange(t, x.agentPath, hdr(2, tStatus, 0, 0)), tStatus, codeFrame)
		wantRefusal(t, exchange(t, x.agentPath, hdr(1, tStatus, 0, 33)), tStatus, codeFrame)
		wantRefusal(t, exchange(t, x.agentPath, hdr(1, tStatus, 0, 0)), tStatus, codeThrottle)
	})
	t.Run("invalid frames draw no token", func(t *testing.T) {
		x := start(t, defaultCfg())
		exhaust(t, x.agentPath, tStatus, 9)
		for range 5 {
			wantRefusal(t, exchange(t, x.agentPath, hdr(1, tStatus, 0, 31)), tStatus, codeFrame)
		}
		wantDispatched(t, exchange(t, x.agentPath, frame(tStatus, nil)), tStatus)
	})
	t.Run("throttle before peer-type on root keyset", func(t *testing.T) {
		x := start(t, defaultCfg())
		for range 5 {
			wantRefusal(t, exchange(t, x.rootPath, hdr(1, tKeyset, 0, 10)), tKeyset, codePeer)
		}
		wantRefusal(t, exchange(t, x.rootPath, hdr(1, tKeyset, 0, 10)), tKeyset, codeThrottle)
	})
	t.Run("throttle before agent 0x07 early answer", func(t *testing.T) {
		x := start(t, defaultCfg())
		for range 5 {
			wantEarly(t, exchange(t, x.agentPath, hdr(1, tKeyMin, 0, 100)), tKeyMin, EarlyAgentKeysetWithMinimum)
		}
		wantRefusal(t, exchange(t, x.agentPath, hdr(1, tKeyMin, 0, 100)), tKeyMin, codeThrottle)
		if n := x.h.counts().earlyN; n != 5 {
			t.Fatalf("%d signed early replies, want 5 (rate limit bounds signatures)", n)
		}
	})
	t.Run("throttle before result key", func(t *testing.T) {
		x := sockTree(t)
		x.h.keyUnavailable = true
		x.startWith(defaultCfg())
		for range 10 {
			wantRefusal(t, exchange(t, x.agentPath, hdr(1, tExecute, 0, 10)), tExecute, codeNoKey)
		}
		wantRefusal(t, exchange(t, x.agentPath, hdr(1, tExecute, 0, 10)), tExecute, codeThrottle)
	})
	t.Run("result key before busy and oversized", func(t *testing.T) {
		x := sockTree(t)
		x.h.keyUnavailable, x.h.slotHeld = true, true
		x.startWith(defaultCfg())
		wantRefusal(t, exchange(t, x.agentPath, hdr(1, tExecute, 0, 16385)), tExecute, codeNoKey)
		if n := x.h.counts(); n.acquires != 0 || n.earlyN != 0 {
			t.Fatalf("slot or early touched with key unavailable: %+v", n)
		}
	})
	t.Run("busy before oversized and malformed", func(t *testing.T) {
		x := sockTree(t)
		x.h.slotHeld = true
		x.startWith(defaultCfg())
		for _, n := range []uint32{0, 16385, math.MaxUint32, 5} {
			wantRefusal(t, exchange(t, x.agentPath, hdr(1, tExecute, 0, n)), tExecute, codeBusy)
		}
		if n := x.h.counts(); n.earlyN != 0 || n.dispatches != 0 || n.releases != 0 {
			t.Fatalf("busy request reached the handler: %+v", n)
		}
	})
	t.Run("root execute: result key before peer-type", func(t *testing.T) {
		x := sockTree(t)
		x.h.keyUnavailable = true
		x.startWith(defaultCfg())
		wantRefusal(t, exchange(t, x.rootPath, hdr(1, tExecute, 0, 10)), tExecute, codeNoKey)
	})
	t.Run("root execute: busy before peer-type", func(t *testing.T) {
		x := sockTree(t)
		x.h.slotHeld = true
		x.startWith(defaultCfg())
		wantRefusal(t, exchange(t, x.rootPath, hdr(1, tExecute, 0, 10)), tExecute, codeBusy)
	})
	t.Run("root execute: peer not allowed releases slot", func(t *testing.T) {
		x := start(t, defaultCfg())
		wantRefusal(t, exchange(t, x.rootPath, frame(tExecute, []byte("FAKE-ENVELOPE"))), tExecute, codePeer)
		eventually(t, 2*time.Second, "release", func() bool { return x.h.counts().releases == 1 })
		if n := x.h.counts(); n.acquires != 1 || n.doubleRelease != 0 || n.dispatches != 0 || n.earlyN != 0 {
			t.Fatalf("counts %+v", n)
		}
	})
}

// --- R10 peer-type table and R12 lengths ---

func TestRootPeerNotAllowed(t *testing.T) {
	for _, ty := range []Type{tKeyset, tCatalog, tManifst} {
		for _, n := range []uint32{0, 1, 10, 4096, 262144, 262145, math.MaxUint32} {
			x := start(t, defaultCfg())
			// Header only: refused before the payload is read.
			wantRefusal(t, exchange(t, x.rootPath, hdr(1, ty, 0, n)), ty, codePeer)
			if c := x.h.counts(); c.dispatches != 0 || c.earlyN != 0 {
				t.Fatalf("type %#x length %d reached the handler: %+v", byte(ty), n, c)
			}
		}
	}
}

func TestAgentKeysetWithMinimum(t *testing.T) {
	for _, n := range []uint32{0, 8, 9, 100, 4104, 4105, math.MaxUint32} {
		x := start(t, defaultCfg())
		// Header only: the answer must come without reading the payload.
		wantEarly(t, exchange(t, x.agentPath, hdr(1, tKeyMin, 0, n)), tKeyMin, EarlyAgentKeysetWithMinimum)
		e := x.h.earlyCalls()
		if len(e) != 1 || e[0] != (earlyCall{PeerAgent, tKeyMin, EarlyAgentKeysetWithMinimum}) {
			t.Fatalf("Early calls %+v", e)
		}
		if x.h.counts().dispatches != 0 {
			t.Fatal("agent 0x07 dispatched")
		}
	}
}

type lenCase struct {
	root  bool
	ty    Type
	n     int
	early Early // 0: dispatch expected
}

func lengthCases() []lenCase {
	var cs []lenCase
	add := func(root bool, ty Type, ok []int, bad []int, why Early) {
		for _, n := range ok {
			cs = append(cs, lenCase{root, ty, n, 0})
		}
		for _, n := range bad {
			cs = append(cs, lenCase{root, ty, n, why})
		}
	}
	add(false, tExecute, []int{1, 2, 16384}, []int{16385, 16386, 1 << 20}, EarlyOversized)
	add(false, tExecute, nil, []int{0}, EarlyMalformed)
	add(false, tKeyset, []int{1, 4096}, []int{0, 4097, 262145}, EarlyDocInvalid)
	add(false, tCatalog, []int{1, 262144}, []int{0, 262145, 1 << 24}, EarlyDocInvalid)
	add(false, tManifst, []int{1, 32768}, []int{0, 32769}, EarlyDocInvalid)
	add(false, tCA, []int{1, 16384}, []int{0, 16385}, EarlyDocInvalid)
	add(true, tCA, []int{1, 16384}, []int{0, 16385}, EarlyDocInvalid)
	add(true, tKeyMin, []int{9, 10, 4104}, []int{0, 1, 8, 4105, 262144}, EarlyDocInvalid)
	return cs
}

func TestLengthLimits(t *testing.T) {
	for _, tc := range lengthCases() {
		x := start(t, defaultCfg())
		path, peer := x.agentPath, PeerAgent
		if tc.root {
			path, peer = x.rootPath, PeerRoot
		}
		if tc.early != 0 {
			got := exchange(t, path, hdr(1, tc.ty, 0, u32(tc.n)))
			wantEarly(t, got, tc.ty, tc.early)
			e := x.h.earlyCalls()
			if len(e) != 1 || e[0] != (earlyCall{peer, tc.ty, tc.early}) {
				t.Fatalf("type %#x length %d: Early calls %+v", byte(tc.ty), tc.n, e)
			}
			if x.h.counts().dispatches != 0 {
				t.Fatalf("type %#x length %d dispatched", byte(tc.ty), tc.n)
			}
		} else {
			p := bytes.Repeat([]byte{0x42}, tc.n)
			p[0] = 0x01
			got := exchange(t, path, frame(tc.ty, p))
			wantDispatched(t, got, tc.ty)
			d := x.h.dispatchCalls()
			if len(d) != 1 || !bytes.Equal(d[0].Payload, p) || d[0].Peer != peer || d[0].Type != tc.ty ||
				d[0].UID != ownUID() || d[0].PID != ownPID() {
				t.Fatalf("type %#x length %d: dispatch mismatch", byte(tc.ty), tc.n)
			}
			if x.h.counts().earlyN != 0 {
				t.Fatal("Early called for a valid length")
			}
		}
		if tc.ty == tExecute {
			eventually(t, 2*time.Second, "release", func() bool { return x.h.counts().releases == 1 })
			if c := x.h.counts(); c.acquires != 1 || c.doubleRelease != 0 {
				t.Fatalf("execute slot %+v", c)
			}
		}
	}
}

// --- R16 payload read, R14 trailing bytes ---

func TestPayloadShort(t *testing.T) {
	for _, tc := range []struct {
		ty   Type
		n    uint32
		sent int
		eof  bool
	}{
		{tStatus, 32, 0, false}, {tStatus, 32, 31, false}, {tStatus, 32, 10, true},
		{tExecute, 100, 99, false}, {tExecute, 16384, 0, true},
		{tCatalog, 262144, 1000, false}, {tCA, 50, 1, true},
	} {
		x := start(t, defaultCfg())
		cl := mustDial(t, x.agentPath)
		cl.write(append(hdr(1, tc.ty, 0, tc.n), make([]byte, tc.sent)...))
		if tc.eof {
			cl.closeWrite()
		}
		got, closed := cl.readAll(3 * time.Second)
		if !closed {
			t.Fatalf("type %#x: payload timeout did not close", byte(tc.ty))
		}
		wantNothing(t, got)
		c := x.h.counts()
		if c.dispatches != 0 || c.earlyN != 0 {
			t.Fatalf("short payload reached handler: %+v", c)
		}
		if tc.ty == tExecute {
			eventually(t, 2*time.Second, "release", func() bool { return x.h.counts().releases == 1 })
			if c := x.h.counts(); c.acquires != 1 || c.doubleRelease != 0 {
				t.Fatalf("execute slot %+v", c)
			}
		}
	}
}

func TestTrailingBytesIgnored(t *testing.T) {
	x := start(t, defaultCfg())
	got := exchange(t, x.agentPath, append(frame(tStatus, nil), bytes.Repeat([]byte{0xEE}, 4096)...))
	wantDispatched(t, got, tStatus)
	env := []byte("FAKE-ENV")
	second := frame(tStatus, nil)
	got = exchange(t, x.agentPath, append(append(frame(tExecute, env), second...), 0xEE, 0xEE))
	wantDispatched(t, got, tExecute)
	d := x.h.dispatchCalls()
	if len(d) != 2 || !bytes.Equal(d[1].Payload, env) {
		t.Fatalf("dispatch saw %d calls; last payload must be the declared %d bytes", len(d), len(env))
	}
}

// R7: one reply, then close; a second frame on the connection gets nothing.
func TestOneRequestPerConnection(t *testing.T) {
	x := start(t, defaultCfg())
	cl := mustDial(t, x.agentPath)
	cl.write(frame(tStatus, nil))
	time.Sleep(50 * time.Millisecond)
	cl.write(frame(tStatus, nil))
	got, closed := cl.readAll(3 * time.Second)
	if !closed {
		t.Fatal("connection kept open after the reply")
	}
	wantDispatched(t, got, tStatus)
	if n := x.h.counts().dispatches; n != 1 {
		t.Fatalf("%d dispatches on one connection, want 1", n)
	}
}

// --- Handler failures ---

func TestHandlerFailures(t *testing.T) {
	t.Run("dispatch error", func(t *testing.T) {
		x := sockTree(t)
		x.h.dispatchErr = errors.New("FAKE-DISPATCH-FAILURE")
		x.startWith(defaultCfg())
		wantNothing(t, exchangeOnce(t, x.agentPath, frame(tStatus, nil)))
		wantNothing(t, exchangeOnce(t, x.agentPath, frame(tExecute, []byte("FAKE"))))
		eventually(t, 2*time.Second, "release", func() bool { return x.h.counts().releases == 1 })
	})
	t.Run("early error", func(t *testing.T) {
		x := sockTree(t)
		x.h.earlyErr = errors.New("FAKE-SIGN-FAILURE")
		x.startWith(defaultCfg())
		wantNothing(t, exchangeOnce(t, x.agentPath, hdr(1, tExecute, 0, 16385)))
		wantNothing(t, exchangeOnce(t, x.agentPath, hdr(1, tKeyMin, 0, 9)))
		eventually(t, 2*time.Second, "release", func() bool { return x.h.counts().releases == 1 })
	})
	for _, tc := range []struct {
		size int
		ok   bool
	}{{maxReply, true}, {maxReply + 1, false}, {1 << 20, false}} {
		x := sockTree(t)
		x.h.replySize = tc.size
		x.startWith(defaultCfg())
		got := exchange(t, x.agentPath, frame(tStatus, nil))
		if !tc.ok {
			wantNothing(t, got)
			continue
		}
		r := parseReply(t, got, tStatus)
		if r.Type != 0x81 || len(r.Payload) != tc.size {
			t.Fatalf("reply type %#x size %d", r.Type, len(r.Payload))
		}
	}
}

// --- R26/R31 execute gates ---

func TestExecuteGates(t *testing.T) {
	t.Run("result key unavailable", func(t *testing.T) {
		x := sockTree(t)
		x.h.keyUnavailable = true
		x.startWith(defaultCfg())
		wantRefusal(t, exchange(t, x.agentPath, frame(tExecute, []byte("FAKE"))), tExecute, codeNoKey)
		if c := x.h.counts(); c.acquires != 0 || c.dispatches != 0 {
			t.Fatalf("%+v", c)
		}
		// Other types are still served without the key.
		wantDispatched(t, exchange(t, x.agentPath, frame(tStatus, nil)), tStatus)
	})
	t.Run("busy", func(t *testing.T) {
		x := sockTree(t)
		x.h.slotHeld = true
		x.startWith(defaultCfg())
		wantRefusal(t, exchange(t, x.agentPath, hdr(1, tExecute, 0, 100)), tExecute, codeBusy)
	})
	t.Run("second execute while first dispatched is busy; status and install served", func(t *testing.T) {
		x := start(t, defaultCfg())
		unblock := x.h.setBlock(tExecute)
		first := mustDial(t, x.agentPath)
		first.write(frame(tExecute, []byte("FAKE-ENV-1")))
		waitStarted(t, x.h, 1)
		wantRefusal(t, exchange(t, x.agentPath, frame(tExecute, []byte("FAKE-ENV-2"))), tExecute, codeBusy)
		wantDispatched(t, exchange(t, x.agentPath, frame(tStatus, nil)), tStatus)
		wantDispatched(t, exchange(t, x.agentPath, frame(tCA, []byte("FAKE-PEM"))), tCA)
		wantDispatched(t, exchange(t, x.rootPath, frame(tStatus, nil)), tStatus)
		wantDispatched(t, exchange(t, x.rootPath, frame(tKeyMin, make([]byte, 20))), tKeyMin)
		close(unblock)
		got, closed := first.readAll(3 * time.Second)
		if !closed {
			t.Fatal("first execute not closed")
		}
		wantDispatched(t, got, tExecute)
		eventually(t, 2*time.Second, "release", func() bool { return x.h.counts().releases == 1 })
		// The slot is free again.
		wantDispatched(t, exchange(t, x.agentPath, frame(tExecute, []byte("FAKE-ENV-3"))), tExecute)
	})
}

// --- R49 stop ---

func TestShutdown(t *testing.T) {
	slow := defaultCfg()
	slow.header, slow.payload = 3*time.Second, 3*time.Second

	t.Run("header after stop", func(t *testing.T) {
		x := start(t, slow)
		cl := mustDial(t, x.agentPath)
		b := frame(tStatus, nil)
		cl.write(b[:3])
		time.Sleep(100 * time.Millisecond)
		x.stop()
		time.Sleep(100 * time.Millisecond)
		cl.write(b[3:])
		got, _ := cl.readAll(5 * time.Second)
		wantRefusal(t, got, tStatus, codeStop)
		if x.h.counts().dispatches != 0 {
			t.Fatal("dispatched after stop")
		}
	})
	t.Run("payload completes after stop", func(t *testing.T) {
		for _, ty := range []Type{tStatus, tExecute, tCA} {
			x := start(t, slow)
			cl := mustDial(t, x.agentPath)
			b := frame(ty, append([]byte("PAYLOAD-MARKER"), make([]byte, 18)...))
			cl.write(b[:14])
			time.Sleep(100 * time.Millisecond)
			x.stop()
			time.Sleep(100 * time.Millisecond)
			cl.write(b[14:])
			got, _ := cl.readAll(5 * time.Second)
			wantRefusal(t, got, ty, codeStop)
			if x.h.counts().dispatches != 0 {
				t.Fatalf("type %#x dispatched after stop", byte(ty))
			}
			if ty == tExecute {
				eventually(t, 2*time.Second, "release", func() bool { return x.h.counts().releases == 1 })
				if c := x.h.counts(); c.doubleRelease != 0 {
					t.Fatalf("%+v", c)
				}
			}
		}
	})
	t.Run("throttle still before stop", func(t *testing.T) {
		x := start(t, slow)
		exhaust(t, x.rootPath, tStatus, 10)
		cl := mustDial(t, x.rootPath)
		b := frame(tStatus, nil)
		cl.write(b[:2])
		time.Sleep(100 * time.Millisecond)
		x.stop()
		time.Sleep(100 * time.Millisecond)
		cl.write(b[2:])
		got, _ := cl.readAll(5 * time.Second)
		wantRefusal(t, got, tStatus, codeThrottle)
	})
	t.Run("dispatched execute finishes and Serve waits", func(t *testing.T) {
		x := start(t, defaultCfg())
		unblock := x.h.setBlock(tExecute)
		cl := mustDial(t, x.agentPath)
		cl.write(frame(tExecute, []byte("FAKE-ENV")))
		waitStarted(t, x.h, 1)
		x.stop()
		// New connections are no longer accepted.
		eventually(t, 2*time.Second, "listener closed", func() bool {
			c, err := dial(x.agentPath)
			if err != nil {
				return true
			}
			c.close()
			return false
		})
		if _, done := x.waitDone(200 * time.Millisecond); done {
			t.Fatal("Serve returned while an EXECUTE was dispatched")
		}
		close(unblock)
		got, closed := cl.readAll(3 * time.Second)
		if !closed {
			t.Fatal("not closed")
		}
		wantDispatched(t, got, tExecute)
		err, done := x.waitDone(3 * time.Second)
		if !done || err != nil {
			t.Fatalf("Serve after stop: done=%v err=%v", done, err)
		}
		if _, err := dial(x.rootPath); err == nil {
			t.Fatal("root socket still accepts after stop")
		}
	})
	t.Run("idle connection does not hold Serve forever", func(t *testing.T) {
		x := start(t, defaultCfg())
		_ = mustDial(t, x.rootPath)
		time.Sleep(50 * time.Millisecond)
		x.stop()
		err, done := x.waitDone(3 * time.Second)
		if !done || err != nil {
			t.Fatalf("Serve: done=%v err=%v", done, err)
		}
	})
}

// --- R27 connection caps ---

func TestConnectionCaps(t *testing.T) {
	for _, tc := range []struct {
		name      string
		root      bool
		cap       int
		otherPath func(*harness) string
	}{
		{"agent", false, 6, func(x *harness) string { return x.rootPath }},
		{"root", true, 2, func(x *harness) string { return x.agentPath }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := start(t, defaultCfg())
			path := x.agentPath
			if tc.root {
				path = x.rootPath
			}
			unblock := x.h.setBlock(tStatus)
			var held []*client
			for range tc.cap {
				c := mustDial(t, path)
				c.write(frame(tStatus, nil))
				held = append(held, c)
			}
			waitStarted(t, x.h, tc.cap)
			// Over the cap: closed at once, zero bytes, accept loop keeps going.
			began := time.Now()
			for i := range 30 {
				c, err := dial(path)
				if err != nil {
					continue // backlog full is also a refusal
				}
				c.write(frame(tStatus, nil))
				got, closed := c.readAll(2 * time.Second)
				c.close()
				if !closed || len(got) != 0 {
					t.Fatalf("connection %d over the cap: closed=%v bytes=%d", tc.cap+i+1, closed, len(got))
				}
			}
			if time.Since(began) > 5*time.Second {
				t.Fatalf("over-cap connections took %v; the accept loop must not block", time.Since(began))
			}
			// The other socket is served while this one is at its cap.
			x.h.mu.Lock()
			delete(x.h.block, tStatus)
			x.h.mu.Unlock()
			oc := mustDial(t, tc.otherPath(x))
			oc.write(frame(tStatus, nil))
			got, closed := oc.readAll(3 * time.Second)
			if !closed {
				t.Fatal("other socket not served")
			}
			wantDispatched(t, got, tStatus)
			close(unblock)
			for _, c := range held {
				got, closed := c.readAll(3 * time.Second)
				if !closed {
					t.Fatal("held connection not finished")
				}
				wantDispatched(t, got, tStatus)
			}
			// Slots are free again.
			x.clock.Advance(time.Hour)
			eventually(t, 2*time.Second, "slot release", func() bool {
				c, err := dial(path)
				if err != nil {
					return false
				}
				defer c.close()
				c.write(frame(tStatus, nil))
				got, _ := c.readAll(2 * time.Second)
				return len(got) > 0
			})
		})
	}
}

// Idle connections count toward the cap until the header timeout frees them.
func TestCapIdleConnectionsReleasedByTimeout(t *testing.T) {
	x := start(t, defaultCfg())
	for range 6 {
		_ = mustDial(t, x.agentPath)
	}
	time.Sleep(50 * time.Millisecond)
	c := mustDial(t, x.agentPath)
	c.write(frame(tStatus, nil))
	got, closed := c.readAll(time.Second)
	if !closed || len(got) != 0 {
		t.Fatalf("7th connection: closed=%v bytes=%d", closed, len(got))
	}
	wantDispatched(t, exchange(t, x.rootPath, frame(tStatus, nil)), tStatus)
	time.Sleep(600 * time.Millisecond) // past the 300ms header timeout
	wantDispatched(t, exchange(t, x.agentPath, frame(tStatus, nil)), tStatus)
}

// Thousands-of-requests style flood: many concurrent agent connections never
// starve the root socket.
func TestFloodDoesNotStarveRoot(t *testing.T) {
	x := start(t, defaultCfg())
	stop := make(chan struct{})
	finished := make(chan struct{})
	outstanding := make(chan struct{}, 64) // bounds the test's own descriptors
	go func() {
		defer close(finished)
		for {
			select {
			case <-stop:
				return
			case outstanding <- struct{}{}:
			}
			c, err := dial(x.agentPath)
			if err != nil {
				<-outstanding
				continue
			}
			c.write(hdr(1, tStatus, 0, 0)[:4])
			go func() { time.Sleep(400 * time.Millisecond); c.close(); <-outstanding }()
		}
	}()
	time.Sleep(100 * time.Millisecond)
	for range 5 {
		x.clock.Advance(time.Hour)
		wantDispatched(t, exchange(t, x.rootPath, frame(tStatus, nil)), tStatus)
	}
	close(stop)
	<-finished
}

// --- R2 close-on-exec ---

func TestSocketDescriptorsCloseOnExec(t *testing.T) {
	x := start(t, defaultCfg())
	unblock := x.h.setBlock(tStatus)
	defer close(unblock)
	c := mustDial(t, x.agentPath)
	c.write(frame(tStatus, nil))
	waitStarted(t, x.h, 1)
	fdinfo, err := os.OpenRoot("/proc/self/fdinfo")
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	defer func() { _ = fdinfo.Close() }()
	fds, err := os.OpenRoot("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	defer func() { _ = fds.Close() }()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	sockets := 0
	for _, e := range entries {
		target, err := fds.Readlink(e.Name())
		if err != nil || !strings.HasPrefix(target, "socket:") {
			continue
		}
		info, err := fdinfo.ReadFile(e.Name())
		if err != nil {
			continue
		}
		sockets++
		for _, line := range strings.Split(string(info), "\n") {
			if !strings.HasPrefix(line, "flags:") {
				continue
			}
			flags, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "flags:")), 8, 64)
			if err != nil {
				t.Fatal(err)
			}
			if flags&0o2000000 == 0 {
				t.Fatalf("socket fd %s (%s) is not close-on-exec", e.Name(), target)
			}
		}
	}
	// Two listeners, one accepted connection, one client.
	if sockets < 4 {
		t.Fatalf("saw %d socket descriptors, want at least 4", sockets)
	}
}
