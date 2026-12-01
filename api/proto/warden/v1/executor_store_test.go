package wardenv1_test

// Contract tests for the executor store records of action-envelope §4.4.1
// (issue #92): ActionRecord, KeyRecord and Watermark, decoded only through
// the shared strict wire scanner (R13, §4.4.4). As in trust_state_test.go,
// the messages are looked up by name at run time, so these tests compile
// before executor_store.proto exists and fail until it does.
//
// The scanner checks the encoding only. The §4.4.1 value rules (required
// fields, "absent exactly when", ranges, an ADVANCED watermark missing a
// value, OQ39) belong to the executor's store decoder (issue #77).

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	"github.com/nofal82/warden-agent/internal/envelope/wirescan"
)

// Whole-message limits of §4.4.1.
const (
	maxActionRecordBytes = 512
	maxKeyRecordBytes    = 512
	maxWatermarkBytes    = 64
)

// Enum numbers as §4.4.1, executor-ipc §4.6.1 and typed-action-catalog
// §4.8 number them.
const (
	stStarted       = 1
	stSucceeded     = 2
	stFailed        = 3
	classRead       = 1
	classAct        = 2
	psFailed        = 3
	ecExitNonzero   = 1
	wmInitial       = 1
	wmAdvanced      = 2
	maxEnvelopeTime = uint64(1)<<40 - 1 // §4.2 expires_at, R16
	maxRecordedAt   = uint64(maxInt63)
	maxEnvCounter   = uint64(maxInt63)
	storeActionID   = "0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b" // a UUID v7 shape, fake
)

// storeType finds a §4.4.1 message type by name, failing the test (or the
// fuzz set-up) until executor_store.proto exists.
func storeType(tb testing.TB, name string) protoreflect.MessageType {
	tb.Helper()
	mt, err := protoregistry.GlobalTypes.FindMessageByName(protoreflect.FullName("warden.v1." + name))
	if err != nil {
		tb.Fatalf("warden.v1.%s: %v (action-envelope §4.4.1, issue #92)", name, err)
	}
	return mt
}

// Canonical encodings written by hand, so the expected bytes do not
// depend on the encoder under test.

// actionWire is the largest ActionRecord: a 63-character playbook_id,
// expires_at at the §4.2 limit and recorded_at at 2^63 − 1.
func actionWire() []byte {
	return cat(wVarint(1, 1), wBytes(2, fake(0x21, 32)), wBytes(3, fake(0x22, 32)), wVarint(4, maxEnvelopeTime),
		wVarint(5, stStarted), wBytes(6, []byte(longID(1))), wVarint(7, classAct), wVarint(8, maxRecordedAt))
}

// keyStartedWire is a KeyRecord while STARTED: no primitive_status.
func keyStartedWire() []byte {
	return cat(wVarint(1, 1), wBytes(2, []byte(storeActionID)), wBytes(3, fake(0x22, 32)),
		wVarint(4, maxEnvelopeTime), wVarint(5, stStarted))
}

// keyFailedWire is the largest KeyRecord: FAILED with status and code.
func keyFailedWire() []byte {
	return cat(wVarint(1, 1), wBytes(2, []byte(storeActionID)), wBytes(3, fake(0x22, 32)),
		wVarint(4, maxEnvelopeTime), wVarint(5, stFailed), wVarint(6, psFailed), wVarint(7, ecExitNonzero))
}

// Watermarks: INITIAL holds no values; ADVANCED both, here the greatest.
func wmInitialWire() []byte { return cat(wVarint(1, 1), wVarint(2, wmInitial)) }

func wmAdvancedWire() []byte {
	return cat(wVarint(1, 1), wVarint(2, wmAdvanced), wVarint(3, maxRecordedAt), wVarint(4, maxEnvCounter))
}

func actionRecord(t *testing.T) protoreflect.Message {
	t.Helper()
	m := storeType(t, "ActionRecord").New()
	set(t, m, "format_version", uint32(1))
	set(t, m, "idempotency_key_sha256", fake(0x21, 32))
	set(t, m, "body_sha256", fake(0x22, 32))
	set(t, m, "expires_at", int64(maxEnvelopeTime))
	set(t, m, "state", "STORED_STATE_STARTED")
	set(t, m, "playbook_id", longID(1))
	set(t, m, "primitive_class", "PRIMITIVE_CLASS_ACT")
	set(t, m, "recorded_at", maxInt63)
	return m
}

func keyRecord(t *testing.T, failed bool) protoreflect.Message {
	t.Helper()
	m := storeType(t, "KeyRecord").New()
	set(t, m, "format_version", uint32(1))
	set(t, m, "action_id", storeActionID)
	set(t, m, "body_sha256", fake(0x22, 32))
	set(t, m, "expires_at", int64(maxEnvelopeTime))
	set(t, m, "state", "STORED_STATE_STARTED")
	if failed {
		set(t, m, "state", "STORED_STATE_FAILED")
		set(t, m, "primitive_status", "PRIMITIVE_STATUS_FAILED")
		set(t, m, "primitive_error_code", "PRIMITIVE_ERROR_CODE_EXIT_NONZERO")
	}
	return m
}

func watermark(t *testing.T, advanced bool) protoreflect.Message {
	t.Helper()
	m := storeType(t, "Watermark").New()
	set(t, m, "format_version", uint32(1))
	set(t, m, "watermark_state", "WATERMARK_STATE_INITIAL")
	if advanced {
		set(t, m, "watermark_state", "WATERMARK_STATE_ADVANCED")
		set(t, m, "created_at", maxInt63)
		set(t, m, "envelope_counter", maxEnvCounter)
	}
	return m
}

// TestStoreRecordRoundTrip: each record encodes to exactly the canonical
// bytes written by hand, passes the strict scanner and decodes back equal,
// and re-marshals to the same bytes (a writer checks what it writes,
// §4.4.3).
func TestStoreRecordRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		msg  func(*testing.T) protoreflect.Message
		want []byte
	}{
		{"ActionRecord", actionRecord, actionWire()},
		{"KeyRecord STARTED", func(t *testing.T) protoreflect.Message { return keyRecord(t, false) }, keyStartedWire()},
		{"KeyRecord FAILED", func(t *testing.T) protoreflect.Message { return keyRecord(t, true) }, keyFailedWire()},
		{"Watermark INITIAL", func(t *testing.T) protoreflect.Message { return watermark(t, false) }, wmInitialWire()},
		{"Watermark ADVANCED", func(t *testing.T) protoreflect.Message { return watermark(t, true) }, wmAdvancedWire()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := c.msg(t)
			b := detMarshal(t, m)
			if !bytes.Equal(b, c.want) {
				t.Errorf("encoding\n got %x\nwant %x", b, c.want)
			}
			got, err := strictDecode(t, m.Type(), b)
			if err != nil {
				t.Fatalf("strict decode: %v", err)
			}
			if !proto.Equal(got.Interface(), m.Interface()) {
				t.Error("decoded record differs from the original")
			}
			if again := detMarshal(t, got); !bytes.Equal(again, b) {
				t.Errorf("re-marshal differs:\n got %x\nwant %x", again, b)
			}
		})
	}
}

// TestLargestStoreRecords (§4.4.1): the largest record of each kind fits
// its limit, near the size the spec computes (about 160, 100 and 27
// bytes; within 20 %).
func TestLargestStoreRecords(t *testing.T) {
	cases := []struct {
		name         string
		in           []byte
		limit, about int
	}{
		{"ActionRecord", actionWire(), maxActionRecordBytes, 160},
		{"KeyRecord", keyFailedWire(), maxKeyRecordBytes, 100},
		{"Watermark", wmAdvancedWire(), maxWatermarkBytes, 27},
	}
	for _, c := range cases {
		n := len(c.in)
		if n > c.limit {
			t.Errorf("%s: largest is %d bytes, over its limit %d", c.name, n, c.limit)
		}
		if n*5 < c.about*4 || n*5 > c.about*6 {
			t.Errorf("%s: largest is %d bytes, want about %d", c.name, n, c.about)
		}
	}
}

// TestStoreRecordScannerRefuses: encodings the strict scanner (R13
// (b)–(l), §4.4.4) must refuse in each store record, with its sentinel.
func TestStoreRecordScannerRefuses(t *testing.T) {
	act, key, wm := actionWire(), keyFailedWire(), wmAdvancedWire()
	cases := []struct {
		msg, name string
		in        []byte
		want      error
	}{
		{"ActionRecord", "unknown field 9", cat(act, wVarint(9, 1)), wirescan.ErrUnknownField},
		{"ActionRecord", "duplicate state", cat(wVarint(1, 1), wVarint(5, stStarted), wVarint(5, stSucceeded)), wirescan.ErrDuplicateField},
		{"ActionRecord", "body_sha256 as varint", cat(wVarint(1, 1), wBytes(2, fake(0x21, 32)), wVarint(3, 1)),
			wirescan.ErrWireType},
		{"ActionRecord", "group", cat(act, protowire.AppendTag(nil, 9, protowire.StartGroupType),
			protowire.AppendTag(nil, 9, protowire.EndGroupType)), wirescan.ErrGroup},
		{"ActionRecord", "non-minimal format_version", cat([]byte{0x08, 0x81, 0x00}, act[2:]), wirescan.ErrNonCanonical},
		{"ActionRecord", "non-minimal length of body_sha256", cat(wVarint(1, 1), wBytes(2, fake(0x21, 32)),
			[]byte{0x1a}, nonMinimalLen(fake(0x22, 32))), wirescan.ErrNonCanonical},
		{"ActionRecord", "format_version 2^32+1", cat(wVarint(1, 1<<32+1), act[2:]), wirescan.ErrNonCanonical},
		{"ActionRecord", "explicit format_version 0", cat(wVarint(1, 0), act[2:]), wirescan.ErrNonCanonical},
		{"ActionRecord", "explicit empty idempotency_key_sha256", cat(wVarint(1, 1), wBytes(2, nil), act[36:]),
			wirescan.ErrNonCanonical},
		{"ActionRecord", "explicit primitive_class 0", cat(wVarint(1, 1), wBytes(2, fake(0x21, 32)),
			wBytes(3, fake(0x22, 32)), wVarint(5, stStarted), wVarint(7, 0)), wirescan.ErrNonCanonical},
		{"ActionRecord", "recorded_at before primitive_class", cat(wVarint(1, 1), wVarint(5, stStarted),
			wVarint(8, 1), wVarint(7, classRead)), wirescan.ErrNonCanonical},
		{"ActionRecord", "truncated", act[:len(act)-1], wirescan.ErrMalformed},
		{"KeyRecord", "unknown field 8", cat(key, wVarint(8, 1)), wirescan.ErrUnknownField},
		{"KeyRecord", "duplicate action_id", cat(wVarint(1, 1), wBytes(2, []byte(storeActionID)),
			wBytes(2, []byte(storeActionID))), wirescan.ErrDuplicateField},
		{"KeyRecord", "action_id as varint", cat(wVarint(1, 1), wVarint(2, 1)), wirescan.ErrWireType},
		{"KeyRecord", "group", cat(key, protowire.AppendTag(nil, 8, protowire.StartGroupType)), wirescan.ErrGroup},
		{"KeyRecord", "non-minimal expires_at", cat(wVarint(1, 1), wBytes(2, []byte(storeActionID)),
			wBytes(3, fake(0x22, 32)), []byte{0x20, 0x81, 0x00}), wirescan.ErrNonCanonical},
		{"KeyRecord", "explicit primitive_status 0", cat(keyStartedWire(), wVarint(6, 0)), wirescan.ErrNonCanonical},
		{"KeyRecord", "error code before status", cat(wVarint(1, 1), wVarint(5, stFailed), wVarint(7, ecExitNonzero),
			wVarint(6, psFailed)), wirescan.ErrNonCanonical},
		{"KeyRecord", "truncated inside action_id", key[:10], wirescan.ErrMalformed},
		{"Watermark", "unknown field 5", cat(wm, wVarint(5, 1)), wirescan.ErrUnknownField},
		{"Watermark", "duplicate created_at", cat(wVarint(1, 1), wVarint(2, wmAdvanced), wVarint(3, 1), wVarint(3, 2)),
			wirescan.ErrDuplicateField},
		{"Watermark", "envelope_counter as fixed64", cat(wVarint(1, 1), wVarint(2, wmAdvanced), wVarint(3, 1),
			protowire.AppendFixed64(protowire.AppendTag(nil, 4, protowire.Fixed64Type), 1)), wirescan.ErrWireType},
		{"Watermark", "group", cat(wm, protowire.AppendTag(nil, 5, protowire.StartGroupType)), wirescan.ErrGroup},
		{"Watermark", "explicit created_at 0 (damaged watermark never reads as 0)", cat(wVarint(1, 1),
			wVarint(2, wmAdvanced), wVarint(3, 0), wVarint(4, 1)), wirescan.ErrNonCanonical},
		{"Watermark", "explicit envelope_counter 0", cat(wVarint(1, 1), wVarint(2, wmAdvanced), wVarint(3, 1),
			wVarint(4, 0)), wirescan.ErrNonCanonical},
		{"Watermark", "explicit watermark_state 0", cat(wVarint(1, 1), wVarint(2, 0)), wirescan.ErrNonCanonical},
		{"Watermark", "non-minimal envelope_counter", cat(wVarint(1, 1), wVarint(2, wmAdvanced), wVarint(3, 1),
			[]byte{0x20, 0x81, 0x00}), wirescan.ErrNonCanonical},
		{"Watermark", "envelope_counter before created_at", cat(wVarint(1, 1), wVarint(2, wmAdvanced),
			wVarint(4, 1), wVarint(3, 1)), wirescan.ErrNonCanonical},
		{"Watermark", "truncated: last byte cut", wm[:len(wm)-1], wirescan.ErrMalformed},
		// From the security review of #92.
		{"ActionRecord", "explicit state 0", cat(wVarint(1, 1), wVarint(5, 0)), wirescan.ErrNonCanonical},
		{"KeyRecord", "explicit empty action_id", cat(wVarint(1, 1), wBytes(2, nil)), wirescan.ErrNonCanonical},
		{"Watermark", "11-byte varint", cat(wVarint(1, 1), []byte{0x10}, bytes.Repeat([]byte{0x80}, 10), []byte{0x01}),
			wirescan.ErrMalformed},
		{"Watermark", "field number 0", cat([]byte{0x00, 0x01}, wm), wirescan.ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.msg+"/"+c.name, func(t *testing.T) {
			if _, err := strictDecode(t, storeType(t, c.msg), c.in); !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
}

// fuzzCanonical: the strict decode never panics, and whatever it accepts
// is the canonical encoding: deterministic re-marshalling gives identical
// bytes, which decode again to an equal message. So one record has exactly
// one file, byte for byte.
func fuzzCanonical(f *testing.F, name string, seeds ...[]byte) {
	mt := storeType(f, name)
	for _, s := range seeds {
		f.Add(s)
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
			t.Fatal("re-decoded record differs")
		}
	})
}

func FuzzActionRecordDecode(f *testing.F) {
	act := actionWire()
	fuzzCanonical(f, "ActionRecord", nil, act, cat(act, wVarint(9, 1)), cat(wVarint(1, 0), act[2:]),
		cat([]byte{0x08, 0x81, 0x00}, act[2:]), act[:len(act)-1],
		cat(wVarint(1, 1), wBytes(6, []byte{0xff, 0xfe}))) // invalid UTF-8 playbook_id
}

func FuzzKeyRecordDecode(f *testing.F) {
	key := keyFailedWire()
	fuzzCanonical(f, "KeyRecord", nil, key, keyStartedWire(), cat(key, wVarint(8, 1)),
		cat(keyStartedWire(), wVarint(6, 0)), key[:10],
		cat(wVarint(1, 1), wBytes(2, []byte{0xc0, 0x80}))) // invalid UTF-8 action_id
}

func FuzzWatermarkDecode(f *testing.F) {
	wm := wmAdvancedWire()
	fuzzCanonical(f, "Watermark", nil, wm, wmInitialWire(), wVarint(1, 1), cat(wm, wVarint(5, 1)),
		cat(wVarint(1, 1), wVarint(2, wmAdvanced), wVarint(3, 0), wVarint(4, 1)), wm[:len(wm)-1])
}

// TestStoreRecordDecodeRefusesInvalidUTF8: an id that is not UTF-8 never
// decodes (proto3 string), whatever the scanner says.
func TestStoreRecordDecodeRefusesInvalidUTF8(t *testing.T) {
	for msg, in := range map[string][]byte{
		"ActionRecord": cat(wVarint(1, 1), wBytes(6, []byte{0xff, 0xfe})),
		"KeyRecord":    cat(wVarint(1, 1), wBytes(2, []byte{0xc0, 0x80})),
	} {
		if _, err := strictDecode(t, storeType(t, msg), in); err == nil {
			t.Errorf("%s: invalid UTF-8 id decoded", msg)
		}
	}
}

// TestStoreRecordValueRulesLeftToDecoder pins what the scanner accepts
// although §4.4.1 refuses it: a negative time and an unknown enum value.
// These are value rules, so the executor's store decoder (#77) must
// refuse each one; this test fails if the scanner's behaviour changes,
// so the split stays visible.
func TestStoreRecordValueRulesLeftToDecoder(t *testing.T) {
	neg := uint64(1<<64 - 1) // int64 −1 as a 10-byte varint
	cases := []struct {
		msg, name string
		in        []byte
	}{
		{"ActionRecord", "expires_at -1", cat(wVarint(1, 1), wVarint(4, neg))},
		{"ActionRecord", "state 99", cat(wVarint(1, 1), wVarint(5, 99))},
		{"Watermark", "created_at -1", cat(wVarint(1, 1), wVarint(2, wmAdvanced), wVarint(3, neg), wVarint(4, 1))},
		{"Watermark", "watermark_state -1", cat(wVarint(1, 1), wVarint(2, neg))},
	}
	for _, c := range cases {
		if _, err := strictDecode(t, storeType(t, c.msg), c.in); err != nil {
			t.Errorf("%s/%s: scanner refused (%v); move the case to the scanner table", c.msg, c.name, err)
		}
	}
}
