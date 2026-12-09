package truststate

// Trust-state file parser tests, moved unchanged from internal/executor
// with the parser (issue #76; action-envelope §4.4a; AC35). The small
// fixtures below are copies of the executor test fixtures they need: test
// code only, so the package imports nothing from internal/executor.

import (
	"bytes"
	"fmt"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// fakeNow is the executor tests' fixed clock (2027-01-15), in Unix seconds.
const fakeNow int64 = 1_800_000_000

const (
	seqRecorded = wardenv1.SequenceState_SEQUENCE_STATE_RECORDED
	seqNone     = wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED
	hashKnown   = wardenv1.HashState_HASH_STATE_KNOWN
	hashUnknown = wardenv1.HashState_HASH_STATE_UNKNOWN

	recNone    = wardenv1.RecoveryState_RECOVERY_STATE_NO_RECOVERY
	recPending = wardenv1.RecoveryState_RECOVERY_STATE_PENDING
	recCleared = wardenv1.RecoveryState_RECOVERY_STATE_CLEARED
	floorNone  = wardenv1.FloorState_FLOOR_STATE_NO_FLOOR
	floorRec   = wardenv1.FloorState_FLOOR_STATE_FLOOR_RECORDED
)

func h32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func detMarshal(tb testing.TB, m proto.Message) []byte {
	tb.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		tb.Fatalf("marshal: %v", err)
	}
	return b
}

func known(seq uint64, h []byte) *wardenv1.TrustRecord {
	return &wardenv1.TrustRecord{SequenceState: seqRecorded, Sequence: seq, HashState: hashKnown, Hash: h}
}

func noneAccepted() *wardenv1.TrustRecord {
	return &wardenv1.TrustRecord{SequenceState: seqNone, HashState: hashUnknown}
}

func repaired(seq uint64) *wardenv1.TrustRecord {
	return &wardenv1.TrustRecord{SequenceState: seqRecorded, Sequence: seq, HashState: hashUnknown}
}

// installerTS is the installer's file (§4.4a "The installer's file").
func installerTS() *wardenv1.TrustStateFile {
	return &wardenv1.TrustStateFile{
		FormatVersion: 1,
		Keyset:        known(1, h32(0x11)),
		Catalog:       known(1, h32(0x22)),
		Manifest:      noneAccepted(),
		RecoveryState: recNone,
		FloorState:    floorNone,
	}
}

const recTime = fakeNow - 3600

func recoveryID() []byte { return bytes.Repeat([]byte{0x5e}, 24) }

// clearedTS is a recovered server: flag cleared, floor recorded, a frozen
// playbook that is also in unfrozen (frozen again after an unfreeze).
func clearedTS() *wardenv1.TrustStateFile {
	return &wardenv1.TrustStateFile{
		FormatVersion: 1,
		Keyset:        known(4, h32(0x11)),
		Catalog:       known(9, h32(0x22)),
		Manifest:      known(7, h32(0x33)),
		RecoveryState: recCleared,
		RecoveryId:    recoveryID(),
		RecoveryTime:  recTime,
		FloorState:    floorRec,
		RecoveryFloor: recTime + 30,
		Frozen: []*wardenv1.FrozenPlaybook{
			{PlaybookId: "disk-cleanup", FrozenAt: fakeNow - 50},
			{PlaybookId: "service-recover", FrozenAt: fakeNow - 40},
		},
		Unfrozen: []*wardenv1.UnfrozenPlaybook{
			{PlaybookId: "disk-cleanup", UnfrozenAt: fakeNow - 100},
		},
	}
}

func pendingTS() *wardenv1.TrustStateFile {
	ts := clearedTS()
	ts.RecoveryState, ts.FloorState, ts.RecoveryFloor = recPending, floorNone, 0
	return ts
}

func mutTS(base func() *wardenv1.TrustStateFile, f func(*wardenv1.TrustStateFile)) func(testing.TB) []byte {
	return func(tb testing.TB) []byte {
		ts := base()
		f(ts)
		return detMarshal(tb, ts)
	}
}

// padTo appends one unknown bytes field so the encoding is exactly n bytes.
func padTo(tb testing.TB, b []byte, n int) []byte {
	tb.Helper()
	for k := 0; k <= n; k++ {
		out := protowire.AppendBytes(protowire.AppendTag(bytes.Clone(b), 100, protowire.BytesType), make([]byte, k))
		if len(out) == n {
			return out
		}
		if len(out) > n {
			break
		}
	}
	tb.Fatalf("cannot pad to %d", n)
	return nil
}

func manyFrozen(n int) []*wardenv1.FrozenPlaybook {
	out := make([]*wardenv1.FrozenPlaybook, n)
	for i := range out {
		out[i] = &wardenv1.FrozenPlaybook{PlaybookId: fmt.Sprintf("pb-%03d", i), FrozenAt: fakeNow - 1}
	}
	return out
}

// trustStateRefusals are the §4.4a rules, one broken per row.
func trustStateRefusals() []struct {
	name  string
	bytes func(testing.TB) []byte
} {
	return []struct {
		name  string
		bytes func(testing.TB) []byte
	}{
		{"16385 bytes", func(tb testing.TB) []byte { return padTo(tb, detMarshal(tb, installerTS()), 16385) }},
		{"unknown field", func(tb testing.TB) []byte {
			return protowire.AppendVarint(protowire.AppendTag(detMarshal(tb, installerTS()), 99, protowire.VarintType), 1)
		}},
		{"format_version 2", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.FormatVersion = 2 })},
		{"keyset NONE_ACCEPTED", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Keyset = noneAccepted() })},
		{"manifest NONE_ACCEPTED+KNOWN", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.Manifest = &wardenv1.TrustRecord{SequenceState: seqNone, HashState: hashKnown, Hash: h32(0x33)}
		})},
		{"manifest RECORDED+UNKNOWN without PENDING", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Manifest = repaired(9) })},
		{"manifest NONE_ACCEPTED with CLEARED", mutTS(clearedTS, func(ts *wardenv1.TrustStateFile) { ts.Manifest = noneAccepted() })},
		{"FLOOR_RECORDED without CLEARED", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.FloorState, ts.RecoveryFloor = floorRec, recTime
		})},
		{"floor below recovery_time", mutTS(clearedTS, func(ts *wardenv1.TrustStateFile) { ts.RecoveryFloor = recTime - 1 })},
		{"recovery_id 23 bytes", mutTS(pendingTS, func(ts *wardenv1.TrustStateFile) { ts.RecoveryId = ts.RecoveryId[:23] })},
		{"recovery fields with NO_RECOVERY", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.RecoveryId, ts.RecoveryTime = recoveryID(), recTime
		})},
		{"unknown enum value", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.RecoveryState = wardenv1.RecoveryState(4) })},
		{"65 frozen entries", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Frozen = manyFrozen(65) })},
		{"duplicate playbook_id in unfrozen", mutTS(clearedTS, func(ts *wardenv1.TrustStateFile) {
			ts.Unfrozen = append(ts.Unfrozen, &wardenv1.UnfrozenPlaybook{PlaybookId: "disk-cleanup", UnfrozenAt: fakeNow - 90})
		})},
		// Added with the move, so this package reaches its own coverage
		// gate: each row breaks one rule the executor tests covered.
		{"unknown floor_state", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.FloorState = wardenv1.FloorState(5) })},
		{"pending without recovery_time", mutTS(pendingTS, func(ts *wardenv1.TrustStateFile) { ts.RecoveryTime = 0 })},
		{"no keyset record", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Keyset = nil })},
		{"catalog RECORDED with sequence 0", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) { ts.Catalog = known(0, h32(0x22)) })},
		{"keyset sequence_state unspecified", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.Keyset = &wardenv1.TrustRecord{Sequence: 1, HashState: hashKnown, Hash: h32(0x11)}
		})},
		{"keyset hash_state unspecified", mutTS(installerTS, func(ts *wardenv1.TrustStateFile) {
			ts.Keyset = &wardenv1.TrustRecord{SequenceState: seqRecorded, Sequence: 1}
		})},
	}
}

func TestParseTrustStateValid(t *testing.T) {
	for name, ts := range map[string]*wardenv1.TrustStateFile{
		"installer":                 installerTS(),
		"cleared with floor, lists": clearedTS(),
		"64 frozen":                 func() *wardenv1.TrustStateFile { s := installerTS(); s.Frozen = manyFrozen(64); return s }(),
	} {
		t.Run(name, func(t *testing.T) {
			in := detMarshal(t, ts)
			got, err := ParseTrustState(in)
			if err != nil {
				t.Fatalf("ParseTrustState: %v", err)
			}
			if !proto.Equal(got, ts) {
				t.Fatal("parsed state differs from the encoded one")
			}
			out, err := MarshalTrustState(got)
			if err != nil {
				t.Fatalf("MarshalTrustState: %v", err)
			}
			if !bytes.Equal(out, in) {
				t.Fatal("MarshalTrustState does not round-trip to the same bytes")
			}
		})
	}
}

func TestParseTrustStateRefusals(t *testing.T) {
	for _, tc := range trustStateRefusals() {
		t.Run(tc.name, func(t *testing.T) {
			ts, err := ParseTrustState(tc.bytes(t))
			if err == nil || ts != nil {
				t.Fatalf("accepted (ts=%v err=%v)", ts != nil, err)
			}
		})
	}
}

// A writer never writes a file the executor would refuse (§4.4a).
func TestMarshalTrustStateRefusesInvalid(t *testing.T) {
	for name, ts := range map[string]*wardenv1.TrustStateFile{
		"format_version 2": func() *wardenv1.TrustStateFile { s := installerTS(); s.FormatVersion = 2; return s }(),
		// proto refuses to encode a string that is not UTF-8.
		"playbook_id not UTF-8": func() *wardenv1.TrustStateFile {
			s := installerTS()
			s.Frozen = []*wardenv1.FrozenPlaybook{{PlaybookId: "pb-\xff", FrozenAt: fakeNow - 1}}
			return s
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			if b, err := MarshalTrustState(ts); err == nil || b != nil {
				t.Fatalf("marshalled an invalid state (%d bytes, err %v)", len(b), err)
			}
		})
	}
}

// FuzzParseTrustState (AC35): never panics; anything accepted is at most
// MAX_TRUST_STATE_BYTES and re-marshals to exactly the input, so no second
// encoding of a state is accepted.
func FuzzParseTrustState(f *testing.F) {
	f.Add(detMarshal(f, installerTS()))
	f.Add(detMarshal(f, clearedTS()))
	f.Add(detMarshal(f, pendingTS()))
	for _, tc := range trustStateRefusals() {
		f.Add(tc.bytes(f))
	}
	f.Add([]byte{})
	f.Add([]byte{0x08, 0x81, 0x00}) // non-minimal varint for format_version 1
	f.Fuzz(func(t *testing.T, in []byte) {
		ts, err := ParseTrustState(in)
		if err != nil {
			if ts != nil {
				t.Fatal("state returned with an error")
			}
			return
		}
		if len(in) > 16384 || MaxTrustStateBytes != 16384 {
			t.Fatalf("accepted %d bytes", len(in))
		}
		out, err := MarshalTrustState(ts)
		if err != nil {
			t.Fatalf("accepted state does not marshal: %v", err)
		}
		if !bytes.Equal(out, in) {
			t.Fatal("accepted input is not the canonical encoding of its state")
		}
	})
}
