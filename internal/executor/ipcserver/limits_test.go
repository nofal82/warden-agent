//go:build wardentest

package ipcserver

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

type bucketCase struct {
	root   bool
	ty     Type
	burst  int
	refill time.Duration // time for one token
}

// §7: STATUS 2/s burst 10, EXECUTE 2/s burst 10, KEYSET/MANIFEST/CA/0x07
// 10/min burst 5, CATALOG 4/min burst 2, per (socket, type).
func bucketCases() []bucketCase {
	var cs []bucketCase
	for _, root := range []bool{false, true} {
		cs = append(cs,
			bucketCase{root, tStatus, 10, 500 * time.Millisecond},
			bucketCase{root, tExecute, 10, 500 * time.Millisecond},
			bucketCase{root, tKeyset, 5, 6 * time.Second},
			bucketCase{root, tCatalog, 2, 15 * time.Second},
			bucketCase{root, tManifst, 5, 6 * time.Second},
			bucketCase{root, tCA, 5, 6 * time.Second},
			bucketCase{root, tKeyMin, 5, 6 * time.Second},
		)
	}
	return cs
}

func (b bucketCase) name() string {
	s := "agent"
	if b.root {
		s = "root"
	}
	return fmt.Sprintf("%s/%#x", s, byte(b.ty))
}

// throttled sends a header-only request of length 0 (answered without a
// payload read for every type) and reports whether it was throttled.
func throttled(t *testing.T, path string, ty Type) bool {
	t.Helper()
	got := exchange(t, path, hdr(1, ty, 0, 0))
	r := parseReply(t, got, ty)
	return r.Type == ReplyRefusal && refusalCode(t, r) == codeThrottle
}

func TestRateLimitBuckets(t *testing.T) {
	for _, bc := range bucketCases() {
		t.Run(bc.name(), func(t *testing.T) {
			x := start(t, defaultCfg())
			path := x.agentPath
			if bc.root {
				path = x.rootPath
			}
			for i := range bc.burst {
				if throttled(t, path, bc.ty) {
					t.Fatalf("throttled at %d within burst %d (buckets start full)", i+1, bc.burst)
				}
			}
			if !throttled(t, path, bc.ty) {
				t.Fatalf("request %d over burst %d not throttled", bc.burst+1, bc.burst)
			}
			// Just under one token: still throttled.
			x.clock.Advance(bc.refill * 8 / 10)
			if !throttled(t, path, bc.ty) {
				t.Fatal("token refilled early")
			}
			x.clock.Advance(bc.refill * 3 / 10)
			if throttled(t, path, bc.ty) {
				t.Fatal("token not refilled after one interval")
			}
			if !throttled(t, path, bc.ty) {
				t.Fatal("more than one token refilled")
			}
			// A long idle period refills to the burst, never beyond it.
			x.clock.Advance(365 * 24 * time.Hour)
			for i := range bc.burst {
				if throttled(t, path, bc.ty) {
					t.Fatalf("throttled at %d after a year idle", i+1)
				}
			}
			if !throttled(t, path, bc.ty) {
				t.Fatal("bucket grew beyond its burst")
			}
		})
	}
}

// A clock stepped backwards must not mint tokens or panic.
func TestRateLimitClockBackwards(t *testing.T) {
	x := start(t, defaultCfg())
	exhaust(t, x.agentPath, tStatus, 10)
	x.clock.Advance(-time.Hour)
	for range 3 {
		if !throttled(t, x.agentPath, tStatus) {
			t.Fatal("backwards clock minted a token")
		}
	}
	x.clock.Advance(-100 * 365 * 24 * time.Hour)
	if !throttled(t, x.agentPath, tStatus) {
		t.Fatal("backwards clock minted a token")
	}
}

// R17: buckets are per (socket, type); a flooding agent never starves root.
func TestRateLimitIndependence(t *testing.T) {
	for _, bc := range bucketCases() {
		if bc.root {
			continue
		}
		t.Run(bc.name(), func(t *testing.T) {
			x := start(t, defaultCfg())
			for range bc.burst + 20 {
				_ = throttled(t, x.agentPath, bc.ty)
			}
			if !throttled(t, x.agentPath, bc.ty) {
				t.Fatal("agent bucket not exhausted")
			}
			if throttled(t, x.rootPath, bc.ty) {
				t.Fatal("agent flood throttled the root socket's bucket")
			}
			for _, other := range []Type{tStatus, tExecute, tKeyset, tCatalog, tManifst, tCA, tKeyMin} {
				if other == bc.ty {
					continue
				}
				if throttled(t, x.agentPath, other) {
					t.Fatalf("type %#x flood throttled type %#x", byte(bc.ty), byte(other))
				}
			}
		})
	}
}

// R48: refusals are logged without payload bytes.
func TestLogsNeverCarryPayload(t *testing.T) {
	logs := captureLogs(t)
	marker := "PAYLOAD-MARKER-7f3a"
	pad := func(n int) []byte {
		b := []byte(strings.Repeat(marker, n/len(marker)+1))
		return b[:n]
	}
	c := defaultCfg()
	x := sockTree(t)
	x.h.slotHeld = true
	x.startWith(c)
	sends := [][]byte{
		append(hdr(2, tStatus, 0, 32), pad(32)...),          // FRAME_INVALID
		append(hdr(1, tStatus, 0, 33), pad(33)...),          // FRAME_INVALID length
		append(hdr(1, tExecute, 0, 32), pad(32)...),         // BUSY
		append(hdr(1, tKeyset, 0, 32), pad(32)...),          // agent ok type, dispatched
		append(hdr(1, tCatalog, 0, 300000), pad(300000)...), // early doc invalid
	}
	for _, b := range sends {
		_ = exchange(t, x.agentPath, b)
	}
	for _, b := range [][]byte{
		append(hdr(1, tKeyset, 0, 32), pad(32)...), // PEER_NOT_ALLOWED on root
		append(hdr(1, tExecute, 0, 32), pad(32)...),
	} {
		_ = exchange(t, x.rootPath, b)
	}
	// Payload read then timed out.
	cl := mustDial(t, x.agentPath)
	cl.write(append(hdr(1, tCA, 0, 500), pad(100)...))
	_, _ = cl.readAll(3 * time.Second)
	// Throttled with payload attached.
	for range 12 {
		_ = exchange(t, x.agentPath, append(hdr(1, tStatus, 0, 32), pad(32)...))
	}
	out := logs.String()
	if out == "" {
		t.Fatal("no IPC events logged (R48 requires refusals to be logged)")
	}
	for _, enc := range []string{marker, hex.EncodeToString([]byte(marker)), base64.StdEncoding.EncodeToString([]byte(marker))[:16],
		fmt.Sprintf("%q", []byte(marker)[:8]), fmt.Sprintf("%v", []byte(marker)[:8])} {
		if strings.Contains(out, enc) {
			t.Fatalf("payload bytes appear in logs as %q", enc)
		}
	}
}

// R48: at most 10 lines/s with a burst of 50; in one instant of the fake
// clock 200 refusals give at most about 50 lines.
func TestLogLimiter(t *testing.T) {
	logs := captureLogs(t)
	x := start(t, defaultCfg())
	logs.Reset()
	for range 200 {
		_ = exchange(t, x.agentPath, hdr(2, tStatus, 0, 0))
	}
	lines := strings.Count(logs.String(), "\n")
	if lines == 0 {
		t.Fatal("refused frames not logged")
	}
	if lines > 51 {
		t.Fatalf("%d log lines for 200 refusals in one instant, want at most the burst of 50 (+1 summary)", lines)
	}
}
