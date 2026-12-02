//go:build wardentest

package store

// Attack tests for the store decoders and the encoder (action-envelope
// §4.4.1, §4.4.3 "a writer never writes a file the executor would refuse",
// §4.4.4; issue #77). Hash-shaped bytes are built with bytes.Repeat; there
// is no key material here.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// fakeNow is 2027-01-15 in Unix seconds, as in the executor tests.
const fakeNow int64 = 1_800_000_000

const (
	maxEnvTime int64 = 1<<40 - 1 // §4.2 upper bound of expires_at

	stStarted   = wardenv1.StoredState_STORED_STATE_STARTED
	stSucceeded = wardenv1.StoredState_STORED_STATE_SUCCEEDED
	stFailed    = wardenv1.StoredState_STORED_STATE_FAILED

	psSucceeded = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED
	psNoChange  = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_NO_CHANGE
	psFailed    = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED
	psTimedOut  = wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_TIMED_OUT

	ecIO = wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_IO_ERROR

	clsRead = wardenv1.PrimitiveClass_PRIMITIVE_CLASS_READ
	clsAct  = wardenv1.PrimitiveClass_PRIMITIVE_CLASS_ACT

	wmInitial  = wardenv1.WatermarkState_WATERMARK_STATE_INITIAL
	wmAdvanced = wardenv1.WatermarkState_WATERMARK_STATE_ADVANCED

	actionA = "01920f3e-7c4a-7b2d-8e5f-0a1b2c3d4e5f" // UUID v7
)

func h(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

func shaHex(v string) string {
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:])
}

func det(tb testing.TB, m proto.Message) []byte {
	tb.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		tb.Fatalf("marshal: %v", err)
	}
	return b
}

func validAction() *wardenv1.ActionRecord {
	return &wardenv1.ActionRecord{
		FormatVersion:        1,
		IdempotencyKeySha256: h(0x11, 32),
		BodySha256:           h(0x22, 32),
		ExpiresAt:            fakeNow + 300,
		State:                stStarted,
		PlaybookId:           "disk-cleanup",
		PrimitiveClass:       clsAct,
		RecordedAt:           fakeNow,
	}
}

func validKey() *wardenv1.KeyRecord {
	return &wardenv1.KeyRecord{
		FormatVersion: 1,
		ActionId:      actionA,
		BodySha256:    h(0x22, 32),
		ExpiresAt:     fakeNow + 300,
		State:         stStarted,
	}
}

func initialWM() *wardenv1.Watermark {
	return &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmInitial}
}

func advancedWM(created int64, counter uint64) *wardenv1.Watermark {
	return &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmAdvanced, CreatedAt: created, EnvelopeCounter: counter}
}

func act(f func(*wardenv1.ActionRecord)) proto.Message { m := validAction(); f(m); return m }
func key(f func(*wardenv1.KeyRecord)) proto.Message    { m := validKey(); f(m); return m }

// --- protowire helpers ---

func fV(b []byte, num protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, num, protowire.VarintType), v)
}

func fB(b []byte, num protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, num, protowire.BytesType), v)
}

// padTo appends an unknown bytes field 15 so the result is exactly n bytes.
func padTo(tb testing.TB, b []byte, n int) []byte {
	tb.Helper()
	for k := 0; ; k++ {
		out := fB(append([]byte(nil), b...), 15, make([]byte, k))
		if len(out) == n {
			return out
		}
		if len(out) > n {
			tb.Fatalf("padTo: cannot reach %d bytes", n)
		}
	}
}

type kind int

const (
	kAction kind = iota
	kKey
	kWatermark
)

func (k kind) String() string { return [...]string{"ActionRecord", "KeyRecord", "Watermark"}[k] }

func decode(k kind, b []byte) (proto.Message, error) {
	// A typed nil pointer is returned as a nil interface, so callers can
	// tell "no message" from "a message".
	var m proto.Message
	var err error
	switch k {
	case kAction:
		r, e := DecodeActionRecord(b)
		if r != nil {
			m = r
		}
		err = e
	case kKey:
		r, e := DecodeKeyRecord(b)
		if r != nil {
			m = r
		}
		err = e
	default:
		r, e := DecodeWatermark(b)
		if r != nil {
			m = r
		}
		err = e
	}
	return m, err
}

func kindOf(m proto.Message) kind {
	switch m.(type) {
	case *wardenv1.ActionRecord:
		return kAction
	case *wardenv1.KeyRecord:
		return kKey
	}
	return kWatermark
}

// invalidMessages are message values that §4.4.1 refuses. Each is both
// marshalled and decoded (Decode must refuse) and handed to Encode (Encode
// must refuse too).
func invalidMessages() []struct {
	name string
	m    proto.Message
} {
	upper := strings.ToUpper(actionA)
	v4 := "01920f3e-7c4a-4b2d-8e5f-0a1b2c3d4e5f"
	return []struct {
		name string
		m    proto.Message
	}{
		{"action format_version 0", act(func(r *wardenv1.ActionRecord) { r.FormatVersion = 0 })},
		{"action format_version 2", act(func(r *wardenv1.ActionRecord) { r.FormatVersion = 2 })},
		{"action idem hash 31", act(func(r *wardenv1.ActionRecord) { r.IdempotencyKeySha256 = h(1, 31) })},
		{"action idem hash 33", act(func(r *wardenv1.ActionRecord) { r.IdempotencyKeySha256 = h(1, 33) })},
		{"action idem hash empty", act(func(r *wardenv1.ActionRecord) { r.IdempotencyKeySha256 = nil })},
		{"action body hash 31", act(func(r *wardenv1.ActionRecord) { r.BodySha256 = h(1, 31) })},
		{"action body hash 33", act(func(r *wardenv1.ActionRecord) { r.BodySha256 = h(1, 33) })},
		{"action expires_at 0", act(func(r *wardenv1.ActionRecord) { r.ExpiresAt = 0 })},
		{"action expires_at negative", act(func(r *wardenv1.ActionRecord) { r.ExpiresAt = -1 })},
		{"action expires_at 2^40", act(func(r *wardenv1.ActionRecord) { r.ExpiresAt = 1 << 40 })},
		{"action expires_at min int64", act(func(r *wardenv1.ActionRecord) { r.ExpiresAt = math.MinInt64 })},
		{"action recorded_at 0", act(func(r *wardenv1.ActionRecord) { r.RecordedAt = 0 })},
		{"action recorded_at negative", act(func(r *wardenv1.ActionRecord) { r.RecordedAt = -1 })},
		{"action state UNSPECIFIED", act(func(r *wardenv1.ActionRecord) { r.State = 0 })},
		{"action state 99", act(func(r *wardenv1.ActionRecord) { r.State = 99 })},
		{"action class UNSPECIFIED", act(func(r *wardenv1.ActionRecord) { r.PrimitiveClass = 0 })},
		{"action class 7", act(func(r *wardenv1.ActionRecord) { r.PrimitiveClass = 7 })},
		{"action playbook_id empty", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "" })},
		{"action playbook_id one char", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "a" })},
		{"action playbook_id uppercase", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "Disk-cleanup" })},
		{"action playbook_id traversal", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "../etc" })},
		{"action playbook_id leading digit", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "1disk" })},
		{"action playbook_id 64 chars", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "a" + strings.Repeat("b", 63) })},
		{"action playbook_id NUL", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "disk\x00x" })},
		{"action playbook_id option", act(func(r *wardenv1.ActionRecord) { r.PlaybookId = "-config" })},

		{"key format_version 0", key(func(r *wardenv1.KeyRecord) { r.FormatVersion = 0 })},
		{"key format_version 2", key(func(r *wardenv1.KeyRecord) { r.FormatVersion = 2 })},
		{"key rolled back succeeded", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus = wardenv1.StoredState_STORED_STATE_ROLLED_BACK, psSucceeded
		})},
		{"key rolled back timed out", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus = wardenv1.StoredState_STORED_STATE_ROLLED_BACK, psTimedOut
		})},
		{"key action_id v4", key(func(r *wardenv1.KeyRecord) { r.ActionId = v4 })},
		{"key action_id uppercase", key(func(r *wardenv1.KeyRecord) { r.ActionId = upper })},
		{"key action_id 35 chars", key(func(r *wardenv1.KeyRecord) { r.ActionId = actionA[:35] })},
		{"key action_id empty", key(func(r *wardenv1.KeyRecord) { r.ActionId = "" })},
		{"key body hash 31", key(func(r *wardenv1.KeyRecord) { r.BodySha256 = h(1, 31) })},
		{"key body hash 33", key(func(r *wardenv1.KeyRecord) { r.BodySha256 = h(1, 33) })},
		{"key expires_at 0", key(func(r *wardenv1.KeyRecord) { r.ExpiresAt = 0 })},
		{"key expires_at negative", key(func(r *wardenv1.KeyRecord) { r.ExpiresAt = -1 })},
		{"key expires_at 2^40", key(func(r *wardenv1.KeyRecord) { r.ExpiresAt = 1 << 40 })},
		{"key state UNSPECIFIED", key(func(r *wardenv1.KeyRecord) { r.State = 0 })},
		{"key state 99", key(func(r *wardenv1.KeyRecord) { r.State = 99 })},
		{"key STARTED with status", key(func(r *wardenv1.KeyRecord) { r.PrimitiveStatus = psSucceeded })},
		{"key STARTED with error code", key(func(r *wardenv1.KeyRecord) { r.PrimitiveErrorCode = ecIO })},
		{"key SUCCEEDED without status", key(func(r *wardenv1.KeyRecord) { r.State = stSucceeded })},
		{"key FAILED without status", key(func(r *wardenv1.KeyRecord) { r.State = stFailed })},
		{"key SUCCEEDED with FAILED", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stSucceeded, psFailed })},
		{"key SUCCEEDED with TIMED_OUT", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stSucceeded, psTimedOut })},
		{"key FAILED with NO_CHANGE", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stFailed, psNoChange })},
		{"key FAILED with SUCCEEDED", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stFailed, psSucceeded })},
		{"key error code with SUCCEEDED status", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus, r.PrimitiveErrorCode = stSucceeded, psSucceeded, ecIO
		})},
		{"key error code with TIMED_OUT status", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus, r.PrimitiveErrorCode = stFailed, psTimedOut, ecIO
		})},
		{"key undeclared status 50", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stFailed, 50 })},
		{"key undeclared error code 50", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus, r.PrimitiveErrorCode = stFailed, psFailed, 50
		})},

		{"watermark format_version 0", &wardenv1.Watermark{WatermarkState: wmInitial}},
		{"watermark format_version 2", &wardenv1.Watermark{FormatVersion: 2, WatermarkState: wmInitial}},
		{"watermark state UNSPECIFIED", &wardenv1.Watermark{FormatVersion: 1}},
		{"watermark UNSPECIFIED with values", &wardenv1.Watermark{FormatVersion: 1, CreatedAt: fakeNow, EnvelopeCounter: 1}},
		{"watermark state 9", &wardenv1.Watermark{FormatVersion: 1, WatermarkState: 9, CreatedAt: fakeNow, EnvelopeCounter: 1}},
		{"watermark INITIAL with created_at", &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmInitial, CreatedAt: fakeNow}},
		{"watermark INITIAL with counter", &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmInitial, EnvelopeCounter: 5}},
		{"watermark ADVANCED without created_at", &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmAdvanced, EnvelopeCounter: 5}},
		{"watermark ADVANCED without counter", &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmAdvanced, CreatedAt: fakeNow}},
		{"watermark ADVANCED with neither", &wardenv1.Watermark{FormatVersion: 1, WatermarkState: wmAdvanced}},
		{"watermark negative created_at", advancedWM(-1, 1)},
		{"watermark min int64 created_at", advancedWM(math.MinInt64, 1)},
		{"watermark counter 2^63", advancedWM(fakeNow, 1<<63)},
		{"watermark counter max uint64", advancedWM(fakeNow, math.MaxUint64)},
	}
}

// rawRefusals are byte strings the decoders refuse that no message value
// marshals to (wire-level rules, R13 (b)–(l)).
func rawRefusals(tb testing.TB) []struct {
	name string
	k    kind
	b    []byte
} {
	a := det(tb, validAction())
	kr := det(tb, validKey())
	adv := det(tb, advancedWM(fakeNow, 7))
	init := det(tb, initialWM())
	return []struct {
		name string
		k    kind
		b    []byte
	}{
		{"action empty", kAction, nil},
		{"action truncated", kAction, a[:len(a)-1]},
		{"action unknown field 9", kAction, fV(append([]byte(nil), a...), 9, 1)},
		{"action duplicate recorded_at", kAction, fV(append([]byte(nil), a...), 8, uint64(fakeNow))},
		{"action overlong format_version", kAction, append([]byte{0x08, 0x81, 0x00}, a[2:]...)},
		{"action format_version wrong wire type", kAction, append(fB(nil, 1, []byte{1}), a[2:]...)},
		{"action fields out of order", kAction, append(append([]byte(nil), a[2:]...), a[:2]...)},
		{"action oversize 513", kAction, padTo(tb, a, MaxActionRecordBytes+1)},
		{"action at limit with unknown padding", kAction, padTo(tb, a, MaxActionRecordBytes)},
		{"action random bytes", kAction, h(0xff, 40)},
		{"key empty", kKey, nil},
		{"key truncated", kKey, kr[:len(kr)-1]},
		{"key unknown field 8", kKey, fV(append([]byte(nil), kr...), 8, 1)},
		{"key explicit default status", kKey, fV(append([]byte(nil), kr...), 6, 0)},
		{"key explicit default error code", kKey, fV(append([]byte(nil), kr...), 7, 0)},
		{"key oversize 513", kKey, padTo(tb, kr, MaxKeyRecordBytes+1)},
		{"watermark empty", kWatermark, nil},
		{"watermark only format_version", kWatermark, []byte{0x08, 0x01}},
		{"watermark truncated advanced", kWatermark, adv[:len(adv)-1]},
		{"watermark advanced cut to two fields", kWatermark, adv[:4]},
		{"watermark explicit default created_at", kWatermark, fV(append([]byte(nil), init...), 3, 0)},
		{"watermark explicit default counter", kWatermark, fV(append([]byte(nil), init...), 4, 0)},
		{"watermark unknown field 5", kWatermark, fV(append([]byte(nil), adv...), 5, 1)},
		{"watermark counter varint 2^63", kWatermark, fV(fV(fV(fV(nil, 1, 1), 2, 2), 3, uint64(fakeNow)), 4, 1<<63)},
		{"watermark created_at as 2^64-1 (negative)", kWatermark, fV(fV(fV(fV(nil, 1, 1), 2, 2), 3, math.MaxUint64), 4, 1)},
		{"watermark oversize 65", kWatermark, padTo(tb, adv, MaxWatermarkBytes+1)},
		{"watermark text form", kWatermark, []byte("format_version: 1")},
	}
}

func TestDecodeRefusals(t *testing.T) {
	for _, c := range invalidMessages() {
		t.Run(c.name, func(t *testing.T) {
			k := kindOf(c.m)
			b := det(t, c.m)
			if m, err := decode(k, b); err == nil || m != nil {
				t.Fatalf("%v decoder accepted %x (msg %v, err %v)", k, b, m, err)
			}
		})
	}
	for _, c := range rawRefusals(t) {
		t.Run("raw/"+c.name, func(t *testing.T) {
			if m, err := decode(c.k, c.b); err == nil || m != nil {
				t.Fatalf("%v decoder accepted %x (msg %v, err %v)", c.k, c.b, m, err)
			}
		})
	}
}

// validMessages includes the largest values each field allows.
func validMessages() []struct {
	name string
	m    proto.Message
} {
	long := "a" + strings.Repeat("z", 62)
	return []struct {
		name string
		m    proto.Message
	}{
		{"action started act", validAction()},
		{"action read succeeded", act(func(r *wardenv1.ActionRecord) { r.State, r.PrimitiveClass = stSucceeded, clsRead })},
		{"action failed", act(func(r *wardenv1.ActionRecord) { r.State = stFailed })},
		{"action rolled back", act(func(r *wardenv1.ActionRecord) { r.State = wardenv1.StoredState_STORED_STATE_ROLLED_BACK })},
		{"action largest", act(func(r *wardenv1.ActionRecord) {
			r.PlaybookId, r.ExpiresAt, r.RecordedAt = long, maxEnvTime, math.MaxInt64
			r.IdempotencyKeySha256, r.BodySha256 = h(0xff, 32), h(0xff, 32)
		})},
		{"action smallest times", act(func(r *wardenv1.ActionRecord) { r.ExpiresAt, r.RecordedAt, r.PlaybookId = 1, 1, "ab" })},
		{"key started", validKey()},
		{"key succeeded", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stSucceeded, psSucceeded })},
		{"key succeeded no change", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stSucceeded, psNoChange })},
		{"key failed with code", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus, r.PrimitiveErrorCode = stFailed, psFailed, ecIO
		})},
		{"key failed partial", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus, r.PrimitiveErrorCode = stFailed, psFailed, wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_PARTIAL
		})},
		{"key timed out", key(func(r *wardenv1.KeyRecord) { r.State, r.PrimitiveStatus = stFailed, psTimedOut })},
		// OQ39 proposal: V1 never writes ROLLED_BACK, but reads it with no
		// status or FAILED.
		{"key rolled back no status", key(func(r *wardenv1.KeyRecord) { r.State = wardenv1.StoredState_STORED_STATE_ROLLED_BACK })},
		{"key rolled back failed", key(func(r *wardenv1.KeyRecord) {
			r.State, r.PrimitiveStatus, r.PrimitiveErrorCode = wardenv1.StoredState_STORED_STATE_ROLLED_BACK, psFailed, ecIO
		})},
		{"key largest", key(func(r *wardenv1.KeyRecord) {
			r.ActionId, r.ExpiresAt, r.BodySha256 = "ffffffff-ffff-7fff-bfff-ffffffffffff", maxEnvTime, h(0xff, 32)
			r.State, r.PrimitiveStatus, r.PrimitiveErrorCode = stFailed, psFailed, wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_HELPER_OUTPUT_INVALID
		})},
		{"watermark initial", initialWM()},
		{"watermark advanced", advancedWM(fakeNow, 7)},
		{"watermark advanced smallest", advancedWM(1, 1)},
		{"watermark advanced largest", advancedWM(math.MaxInt64, math.MaxInt64)},
	}
}

func TestDecodeAccepts(t *testing.T) {
	for _, c := range validMessages() {
		t.Run(c.name, func(t *testing.T) {
			k := kindOf(c.m)
			b := det(t, c.m)
			m, err := decode(k, b)
			if err != nil {
				t.Fatalf("%v decoder refused a valid record: %v", k, err)
			}
			if !proto.Equal(m, c.m) {
				t.Fatalf("decoded %v, want %v", m, c.m)
			}
			enc, err := Encode(c.m)
			if err != nil || !bytes.Equal(enc, b) {
				t.Fatalf("Encode: %x err %v, want deterministic %x", enc, err, b)
			}
		})
	}
	t.Run("installer watermark bytes", func(t *testing.T) {
		m, err := DecodeWatermark([]byte{0x08, 0x01, 0x10, 0x01})
		if err != nil || m.GetWatermarkState() != wmInitial || m.GetCreatedAt() != 0 || m.GetEnvelopeCounter() != 0 {
			t.Fatalf("INITIAL watermark: %v %v", m, err)
		}
	})
}

func TestEncodeRefusesInvalid(t *testing.T) {
	for _, c := range invalidMessages() {
		t.Run(c.name, func(t *testing.T) {
			if b, err := Encode(c.m); err == nil || b != nil {
				t.Fatalf("Encode wrote %x for an invalid record", b)
			}
		})
	}
	t.Run("nil and foreign messages", func(t *testing.T) {
		for _, m := range []proto.Message{nil, (*wardenv1.ActionRecord)(nil), &wardenv1.TypedRequest{}, &wardenv1.EnvelopeBody{}} {
			if b, err := Encode(m); err == nil || b != nil {
				t.Fatalf("Encode(%T) = %x, %v; want a refusal", m, b, err)
			}
		}
	})
}

func TestName(t *testing.T) {
	for _, v := range []string{"", actionA, "wf-0001:step-restart:1", "../../etc/shadow", "a\x00b", strings.Repeat("k", 128)} {
		got := Name(v)
		if got != shaHex(v) {
			t.Fatalf("Name(%q) = %q, want %q", v, got, shaHex(v))
		}
		if len(got) != 64 || strings.ToLower(got) != got || strings.ContainsAny(got, "/.") {
			t.Fatalf("Name(%q) = %q is not 64 lowercase hex characters", v, got)
		}
	}
}

// --- fuzz ---

func seedAll(f *testing.F, k kind) {
	for _, c := range invalidMessages() {
		if kindOf(c.m) == k {
			f.Add(det(f, c.m))
		}
	}
	for _, c := range validMessages() {
		if kindOf(c.m) == k {
			f.Add(det(f, c.m))
		}
	}
	for _, c := range rawRefusals(f) {
		if c.k == k {
			f.Add(c.b)
		}
	}
}

func fuzzDecode(t *testing.T, k kind, b []byte) {
	m, err := decode(k, b)
	if err != nil {
		if m != nil {
			t.Fatalf("decoder returned a message together with error %v", err)
		}
		return
	}
	enc, err := Encode(m)
	if err != nil {
		t.Fatalf("Encode refused a message its decoder accepted: %v", err)
	}
	if !bytes.Equal(enc, b) {
		t.Fatalf("accepted bytes %x re-encode to %x", b, enc)
	}
}

func FuzzDecodeActionRecord(f *testing.F) {
	seedAll(f, kAction)
	f.Fuzz(func(t *testing.T, b []byte) { fuzzDecode(t, kAction, b) })
}

func FuzzDecodeKeyRecord(f *testing.F) {
	seedAll(f, kKey)
	f.Fuzz(func(t *testing.T, b []byte) { fuzzDecode(t, kKey, b) })
}

func FuzzDecodeWatermark(f *testing.F) {
	seedAll(f, kWatermark)
	f.Fuzz(func(t *testing.T, b []byte) { fuzzDecode(t, kWatermark, b) })
}
