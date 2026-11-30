package wardenv1_test

// Contract tests for the executor's trust-state file of action-envelope
// §4.4a (R34a; issue #87): TrustStateFile, TrustRecord and
// UnfrozenPlaybook, decoded only through the shared strict wire scanner
// (R13). As in trust_document_test.go, the messages are looked up by name
// at run time, never through generated Go types, so these tests compile
// before trust_state.proto exists and fail until it does.
//
// The scanner checks the encoding only. The §4.4a value rules (required
// fields, "present only when", ranges, sorting, cross-field combinations)
// belong to the executor's trust-state decoder and are tested there.

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/nofal82/warden-agent/internal/envelope/wirescan"
)

// maxTrustStateBytes is MAX_TRUST_STATE_BYTES (§4.4a).
const maxTrustStateBytes = 16384

// maxInt63 is 2^63 − 1, the greatest time, floor and sequence (§4.4a).
const maxInt63 = int64(math.MaxInt64)

// Enum numbers of §4.4a and executor-ipc §4.6, as the spec numbers them.
const (
	seqRecorded     = 1
	seqNoneAccepted = 2
	hashKnown       = 1
	hashUnknown     = 2
	recoveryNone    = 1
	recoveryPending = 2
	recoveryCleared = 3
	floorNone       = 1
	floorRecorded   = 2
)

// stateType finds a §4.4a message type by name, failing the test (or the
// fuzz set-up) until trust_state.proto exists.
func stateType(tb testing.TB, name string) protoreflect.MessageType {
	tb.Helper()
	mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName("warden.v1." + name))
	if err != nil {
		tb.Fatalf("warden.v1.%s: %v (action-envelope §4.4a, issue #87)", name, err)
	}
	return mt
}

// Hand-written wire encodings, so the expected bytes do not depend on the
// encoder under test.

func wVarint(num protowire.Number, v uint64) []byte {
	b := protowire.AppendTag(nil, num, protowire.VarintType)
	return protowire.AppendVarint(b, v)
}

func wBytes(num protowire.Number, v []byte) []byte {
	b := protowire.AppendTag(nil, num, protowire.BytesType)
	return protowire.AppendBytes(b, v)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// wRecord is a TrustRecord; zero values are omitted, as a canonical
// encoder omits them.
func wRecord(seqState, seq, hashState uint64, hash []byte) []byte {
	var b []byte
	b = append(b, wVarint(1, seqState)...)
	if seq != 0 {
		b = append(b, wVarint(2, seq)...)
	}
	b = append(b, wVarint(3, hashState)...)
	if len(hash) > 0 {
		b = append(b, wBytes(4, hash)...)
	}
	return b
}

// wEntry is a FrozenPlaybook or an UnfrozenPlaybook (both are
// { 1 playbook_id, 2 time }).
func wEntry(id string, at uint64) []byte {
	return cat(wBytes(1, []byte(id)), wVarint(2, at))
}

// Records of the installer's file (§4.4a): keyset and catalog RECORDED +
// KNOWN, manifest NONE_ACCEPTED + UNKNOWN with no sequence and no hash.
var (
	wKeyset   = wRecord(seqRecorded, 7, hashKnown, fake(0x11, 32))
	wCatalog  = wRecord(seqRecorded, 9, hashKnown, fake(0x12, 32))
	wManifest = wRecord(seqNoneAccepted, 0, hashUnknown, nil)
)

// installerWire is the installer's file (§4.4a) in canonical encoding.
func installerWire() []byte {
	return cat(wVarint(1, 1), wBytes(2, wKeyset), wBytes(3, wCatalog), wBytes(4, wManifest),
		wVarint(5, recoveryNone), wVarint(8, floorNone))
}

// headWire is fields 1–4 of the installer's file, for cases that vary the
// fields after them.
func headWire() []byte {
	return cat(wVarint(1, 1), wBytes(2, wKeyset), wBytes(3, wCatalog), wBytes(4, wManifest))
}

func setRecord(t *testing.T, m protoreflect.Message, name, seqState string, seq uint64, hashState string, hash []byte) {
	t.Helper()
	r := m.Mutable(field(t, m, name)).Message()
	set(t, r, "sequence_state", seqState)
	if seq != 0 {
		set(t, r, "sequence", seq)
	}
	set(t, r, "hash_state", hashState)
	if hash != nil {
		set(t, r, "hash", hash)
	}
}

func installerFile(t *testing.T) protoreflect.Message {
	t.Helper()
	m := stateType(t, "TrustStateFile").New()
	set(t, m, "format_version", uint32(1))
	setRecord(t, m, "keyset", "SEQUENCE_STATE_RECORDED", 7, "HASH_STATE_KNOWN", fake(0x11, 32))
	setRecord(t, m, "catalog", "SEQUENCE_STATE_RECORDED", 9, "HASH_STATE_KNOWN", fake(0x12, 32))
	setRecord(t, m, "manifest", "SEQUENCE_STATE_NONE_ACCEPTED", 0, "HASH_STATE_UNKNOWN", nil)
	set(t, m, "recovery_state", "RECOVERY_STATE_NO_RECOVERY")
	set(t, m, "floor_state", "FLOOR_STATE_NO_FLOOR")
	return m
}

// pendingFile is a file after a repair (R34a, R37): PENDING with its
// recovery fields, manifest RECORDED + UNKNOWN, NO_FLOOR.
func pendingFile(t *testing.T) protoreflect.Message {
	t.Helper()
	m := stateType(t, "TrustStateFile").New()
	set(t, m, "format_version", uint32(1))
	setRecord(t, m, "keyset", "SEQUENCE_STATE_RECORDED", 7, "HASH_STATE_KNOWN", fake(0x11, 32))
	setRecord(t, m, "catalog", "SEQUENCE_STATE_RECORDED", 9, "HASH_STATE_KNOWN", fake(0x12, 32))
	setRecord(t, m, "manifest", "SEQUENCE_STATE_RECORDED", 40, "HASH_STATE_UNKNOWN", nil)
	set(t, m, "recovery_state", "RECOVERY_STATE_PENDING")
	set(t, m, "recovery_id", fake(0x31, 24))
	set(t, m, "recovery_time", int64(1_800_000_000))
	set(t, m, "floor_state", "FLOOR_STATE_NO_FLOOR")
	return m
}

// populatedFile sets every field: CLEARED with its recovery fields and
// FLOOR_RECORDED with the floor (FLOOR_RECORDED exactly when CLEARED,
// §4.4a), n frozen and n unfrozen entries with 63-character ids, and the
// greatest times.
func populatedFile(t *testing.T, n int) protoreflect.Message {
	t.Helper()
	m := stateType(t, "TrustStateFile").New()
	set(t, m, "format_version", uint32(1))
	setRecord(t, m, "keyset", "SEQUENCE_STATE_RECORDED", uint64(maxInt63), "HASH_STATE_KNOWN", fake(0x11, 32))
	setRecord(t, m, "catalog", "SEQUENCE_STATE_RECORDED", uint64(maxInt63), "HASH_STATE_KNOWN", fake(0x12, 32))
	setRecord(t, m, "manifest", "SEQUENCE_STATE_RECORDED", uint64(maxInt63), "HASH_STATE_KNOWN", fake(0x13, 32))
	set(t, m, "recovery_state", "RECOVERY_STATE_CLEARED")
	set(t, m, "recovery_id", fake(0x31, 24))
	set(t, m, "recovery_time", maxInt63)
	set(t, m, "floor_state", "FLOOR_STATE_FLOOR_RECORDED")
	set(t, m, "recovery_floor", maxInt63)
	for i := 0; i < n; i++ {
		f := addMsg(t, m, "frozen")
		set(t, f, "playbook_id", longID(i))
		set(t, f, "frozen_at", maxInt63)
		u := addMsg(t, m, "unfrozen")
		set(t, u, "playbook_id", longID(i))
		set(t, u, "unfrozen_at", maxInt63)
	}
	return m
}

// strictDecode decodes b into a new TrustStateFile through the scanner.
func strictDecode(tb testing.TB, mt protoreflect.MessageType, b []byte) (protoreflect.Message, error) {
	tb.Helper()
	m := mt.New()
	return m, wirescan.Unmarshal(b, m.Interface())
}

// TestTrustStateFileRoundTrip: the installer's file, a file after a
// repair and a fully populated file each pass the strict scanner and
// re-marshal to the same bytes, and the installer's file is exactly the
// canonical encoding written by hand.
func TestTrustStateFileRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		file func(*testing.T) protoreflect.Message
		want []byte // canonical bytes, when known independently
	}{
		{"installer", installerFile, installerWire()},
		{"pending after repair", pendingFile, nil},
		{"cleared with floor and lists", func(t *testing.T) protoreflect.Message { return populatedFile(t, 3) }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := c.file(t)
			b := detMarshal(t, m)
			if c.want != nil && !bytes.Equal(b, c.want) {
				t.Errorf("encoding\n got %x\nwant %x", b, c.want)
			}
			got, err := strictDecode(t, m.Type(), b)
			if err != nil {
				t.Fatalf("strict decode: %v", err)
			}
			if !proto.Equal(got.Interface(), m.Interface()) {
				t.Error("decoded file differs from the original")
			}
			if again := detMarshal(t, got); !bytes.Equal(again, b) {
				t.Errorf("re-marshal differs:\n got %x\nwant %x", again, b)
			}
		})
	}
}

// TestTrustStateFileDeterministicMarshal: a writer checks the encoded
// file before writing it (§4.4a), so the encoding must be stable: the
// same file, built twice, marshals to identical bytes every time.
func TestTrustStateFileDeterministicMarshal(t *testing.T) {
	first := detMarshal(t, populatedFile(t, 64))
	for i := 0; i < 5; i++ {
		if b := detMarshal(t, populatedFile(t, 64)); !bytes.Equal(b, first) {
			t.Fatalf("marshal %d differs from the first", i+1)
		}
	}
}

// TestTrustStateFileScannerRefuses: encodings the strict scanner (R13
// (b)–(e)) must refuse in the trust-state file, each with its sentinel.
func TestTrustStateFileScannerRefuses(t *testing.T) {
	mt := stateType(t, "TrustStateFile")
	frozen := wEntry(longID(1), 1_800_000_000)
	inst := installerWire()
	cases := []struct {
		name string
		in   []byte
		want error
	}{
		{"unknown field 12 at top level", cat(inst, wVarint(12, 1)), wirescan.ErrUnknownField},
		{"unknown field in TrustRecord", cat(wVarint(1, 1), wBytes(2, cat(wKeyset, wVarint(5, 1)))),
			wirescan.ErrUnknownField},
		{"unknown field in FrozenPlaybook", cat(inst, wBytes(10, cat(frozen, wVarint(3, 1)))),
			wirescan.ErrUnknownField},
		{"unknown field in UnfrozenPlaybook", cat(inst, wBytes(11, cat(frozen, wBytes(3, []byte("x"))))),
			wirescan.ErrUnknownField},
		{"duplicate recovery_state", cat(headWire(), wVarint(5, recoveryNone), wVarint(5, recoveryPending),
			wVarint(8, floorNone)), wirescan.ErrDuplicateField},
		{"duplicate keyset (messages would merge)", cat(wVarint(1, 1), wBytes(2, wKeyset), wBytes(2, wKeyset)),
			wirescan.ErrDuplicateField},
		{"duplicate sequence_state in TrustRecord", cat(wVarint(1, 1),
			wBytes(2, cat(wVarint(1, seqRecorded), wVarint(1, seqNoneAccepted), wVarint(3, hashKnown)))),
			wirescan.ErrDuplicateField},
		{"format_version as length-delimited", cat(wBytes(1, []byte{1}), inst[2:]), wirescan.ErrWireType},
		{"keyset as varint", cat(wVarint(1, 1), wVarint(2, 1)), wirescan.ErrWireType},
		{"hash as fixed64 in TrustRecord", cat(wVarint(1, 1), wBytes(2, cat(wVarint(1, seqRecorded),
			wVarint(3, hashKnown), protowire.AppendFixed64(protowire.AppendTag(nil, 4, protowire.Fixed64Type), 1)))),
			wirescan.ErrWireType},
		{"group at top level", cat(inst, protowire.AppendTag(nil, 10, protowire.StartGroupType),
			protowire.AppendTag(nil, 10, protowire.EndGroupType)), wirescan.ErrGroup},
		{"group in TrustRecord", cat(wVarint(1, 1), wBytes(2, protowire.AppendTag(nil, 1, protowire.StartGroupType))),
			wirescan.ErrGroup},
		{"non-minimal format_version varint", cat([]byte{0x08, 0x81, 0x00}, inst[2:]), wirescan.ErrNonCanonical},
		{"non-minimal length prefix of keyset", cat(wVarint(1, 1), []byte{0x12}, nonMinimalLen(wKeyset)),
			wirescan.ErrNonCanonical},
		{"format_version 2^32+1 in a uint32", cat(wVarint(1, 1<<32+1), inst[2:]), wirescan.ErrNonCanonical},
		{"explicit recovery_time 0", cat(headWire(), wVarint(5, recoveryNone), wVarint(7, 0), wVarint(8, floorNone)),
			wirescan.ErrNonCanonical},
		{"explicit empty recovery_id", cat(headWire(), wVarint(5, recoveryNone), wBytes(6, nil), wVarint(8, floorNone)),
			wirescan.ErrNonCanonical},
		{"explicit sequence 0 in TrustRecord", cat(wVarint(1, 1),
			wBytes(2, cat(wVarint(1, seqRecorded), wVarint(2, 0), wVarint(3, hashKnown)))), wirescan.ErrNonCanonical},
		{"floor_state before recovery_state", cat(headWire(), wVarint(8, floorNone), wVarint(5, recoveryNone)),
			wirescan.ErrNonCanonical},
		{"hash_state before sequence_state", cat(wVarint(1, 1),
			wBytes(2, cat(wVarint(3, hashKnown), wVarint(1, seqRecorded)))), wirescan.ErrNonCanonical},
		{"frozen records not consecutive", cat(inst, wBytes(10, frozen), wBytes(11, frozen), wBytes(10, frozen)),
			wirescan.ErrNonCanonical},
		{"truncated: last value missing", inst[:len(inst)-1], wirescan.ErrMalformed},
		{"truncated inside keyset", inst[:10], wirescan.ErrMalformed},
		// List entries and TrustRecord at the same depth as the top level
		// (security review of #87).
		{"duplicate playbook_id in UnfrozenPlaybook", cat(inst, wBytes(11, cat(wBytes(1, []byte(longID(1))),
			wBytes(1, []byte(longID(1))), wVarint(2, 1)))), wirescan.ErrDuplicateField},
		{"playbook_id as varint in FrozenPlaybook", cat(inst, wBytes(10, cat(wVarint(1, 1), wVarint(2, 1)))),
			wirescan.ErrWireType},
		{"group in UnfrozenPlaybook", cat(inst, wBytes(11, protowire.AppendTag(nil, 1, protowire.StartGroupType))),
			wirescan.ErrGroup},
		{"non-minimal unfrozen_at varint", cat(inst, wBytes(11, cat(wBytes(1, []byte(longID(1))),
			[]byte{0x10, 0x81, 0x00}))), wirescan.ErrNonCanonical},
		{"explicit unfrozen_at 0", cat(inst, wBytes(11, cat(wBytes(1, []byte(longID(1))), wVarint(2, 0)))),
			wirescan.ErrNonCanonical},
		{"frozen_at before playbook_id", cat(inst, wBytes(10, cat(wVarint(2, 1), wBytes(1, []byte(longID(1)))))),
			wirescan.ErrNonCanonical},
		{"truncated inside a frozen entry", cat(inst, wBytes(10, frozen[:len(frozen)-1])), wirescan.ErrMalformed},
		{"non-minimal varint in TrustRecord", cat(wVarint(1, 1), wBytes(2, cat([]byte{0x08, 0x81, 0x00},
			wVarint(3, hashKnown)))), wirescan.ErrNonCanonical},
		{"non-minimal length prefix of a frozen entry", cat(inst, []byte{0x52}, nonMinimalLen(frozen)),
			wirescan.ErrNonCanonical},
		{"explicit recovery_state 0", cat(headWire(), wVarint(5, 0), wVarint(8, floorNone)), wirescan.ErrNonCanonical},
		{"explicit sequence_state 0 in TrustRecord", cat(wVarint(1, 1), wBytes(2, cat(wVarint(1, 0),
			wVarint(3, hashKnown)))), wirescan.ErrNonCanonical},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := strictDecode(t, mt, c.in)
			if !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// TestLargestTrustStateFile (§4.4a): 64 frozen and 64 unfrozen entries
// with 63-character ids and every optional field at its greatest value
// fit MAX_TRUST_STATE_BYTES, at about 10.2 KiB as the spec computes.
func TestLargestTrustStateFile(t *testing.T) {
	m := populatedFile(t, 64)
	b := detMarshal(t, m)
	if len(b) > maxTrustStateBytes {
		t.Errorf("largest file is %d bytes, more than MAX_TRUST_STATE_BYTES %d", len(b), maxTrustStateBytes)
	}
	if len(b) < 10_000 || len(b) >= 11_000 {
		t.Errorf("largest file is %d bytes, want about 10.2 KiB (10,000 … 10,999)", len(b))
	}
	if _, err := strictDecode(t, m.Type(), b); err != nil {
		t.Errorf("largest file refused by the strict scanner: %v", err)
	}
}

// FuzzTrustStateFileDecode: the strict decode never panics, and whatever
// it accepts is the canonical encoding: deterministic re-marshalling
// gives the identical bytes, which decode again to an equal message. So
// one trust state has exactly one file, byte for byte.
func FuzzTrustStateFileDecode(f *testing.F) {
	mt := stateType(f, "TrustStateFile")
	inst := installerWire()
	frozen := wEntry(longID(1), 1_800_000_000)
	for _, seed := range [][]byte{
		nil,
		inst,
		cat(inst, wBytes(10, frozen), wBytes(11, frozen)),
		cat(headWire(), wVarint(5, recoveryCleared), wBytes(6, fake(0x31, 24)), wVarint(7, uint64(maxInt63)),
			wVarint(8, floorRecorded), wVarint(9, uint64(maxInt63))),
		cat(inst, wVarint(12, 1)),
		cat(inst, wBytes(10, cat(frozen, wVarint(3, 1)))),
		cat(wVarint(1, 1), wBytes(2, wKeyset), wBytes(2, wKeyset)),
		cat(wBytes(1, []byte{1}), inst[2:]),
		cat(inst, protowire.AppendTag(nil, 10, protowire.StartGroupType)),
		cat([]byte{0x08, 0x81, 0x00}, inst[2:]),
		cat(headWire(), wVarint(5, recoveryNone), wVarint(7, 0), wVarint(8, floorNone)),
		cat(headWire(), wVarint(8, floorNone), wVarint(5, recoveryNone)),
		cat(inst, wBytes(10, frozen), wBytes(11, frozen), wBytes(10, frozen)),
		cat(inst, wBytes(10, cat(wBytes(1, []byte{0xff, 0xfe}), wVarint(2, 1)))), // invalid UTF-8 id
		inst[:10],
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := strictDecode(t, mt, data)
		if err != nil {
			return
		}
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m.Interface())
		if err != nil {
			t.Fatalf("accepted input does not re-marshal: %v", err)
		}
		if !bytes.Equal(b, data) {
			t.Fatalf("accepted a non-canonical encoding:\n  in %x\n out %x", data, b)
		}
		again, err := strictDecode(t, mt, b)
		if err != nil {
			t.Fatalf("re-marshalled bytes refused: %v", err)
		}
		if !proto.Equal(again.Interface(), m.Interface()) {
			t.Fatal("re-decoded file differs")
		}
	})
}

// nonMinimalLen is b with its one-byte length prefix re-encoded in two
// bytes (0x80|n, 0x00), a non-canonical varint. b is under 128 bytes.
func nonMinimalLen(b []byte) []byte {
	lp := protowire.AppendBytes(nil, b)
	return append([]byte{lp[0] | 0x80, 0x00}, lp[1:]...)
}
