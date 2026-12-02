package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/envelope/wirescan"
)

// Patterns of action-envelope §4.2 and §4.4.
var (
	hexRE        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	playbookIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	actionIDRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

const maxEnvelopeTime = 1<<40 - 1 // §4.2 expires_at

var errInvalid = errors.New("store file fails the §4.4.4 checks")

// Name is the record file name of a field value: 64 lowercase hex
// characters of its SHA-256.
func Name(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

// decode is §4.4.4 for one message: the size limit, the strict wire scan,
// every enum value declared, then the message's own value rules.
func decodeStrict[M proto.Message](b []byte, limit int, m M, ok func(M) bool) (M, error) {
	var zero M
	if len(b) > limit {
		return zero, fmt.Errorf("%w: %d bytes, limit %d", errInvalid, len(b), limit)
	}
	if err := wirescan.Unmarshal(b, m); err != nil {
		return zero, fmt.Errorf("%w: %w", errInvalid, err)
	}
	if !declared(m.ProtoReflect()) || !ok(m) {
		return zero, errInvalid
	}
	return m, nil
}

// declared is the store's CheckDeclared: every enum field holds a value
// its enum declares. The store messages are flat, so one level suffices.
func declared(m protoreflect.Message) bool {
	ok := true
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		ok = fd.Kind() != protoreflect.EnumKind || fd.Enum().Values().ByNumber(v.Enum()) != nil
		return ok
	})
	return ok
}

func envelopeTime(t int64) bool { return t >= 1 && t <= maxEnvelopeTime }

// DecodeActionRecord applies §4.4.4 to an ActionRecord file's bytes.
func DecodeActionRecord(b []byte) (*wardenv1.ActionRecord, error) {
	return decodeStrict(b, MaxActionRecordBytes, new(wardenv1.ActionRecord), func(r *wardenv1.ActionRecord) bool {
		return r.GetFormatVersion() == 1 && len(r.GetIdempotencyKeySha256()) == sha256.Size &&
			len(r.GetBodySha256()) == sha256.Size && envelopeTime(r.GetExpiresAt()) &&
			r.GetState() != wardenv1.StoredState_STORED_STATE_UNSPECIFIED && playbookIDRE.MatchString(r.GetPlaybookId()) &&
			r.GetPrimitiveClass() != wardenv1.PrimitiveClass_PRIMITIVE_CLASS_UNSPECIFIED && r.GetRecordedAt() >= 1
	})
}

// DecodeKeyRecord applies §4.4.4 to a KeyRecord file's bytes.
func DecodeKeyRecord(b []byte) (*wardenv1.KeyRecord, error) {
	return decodeStrict(b, MaxKeyRecordBytes, new(wardenv1.KeyRecord), func(r *wardenv1.KeyRecord) bool {
		return r.GetFormatVersion() == 1 && actionIDRE.MatchString(r.GetActionId()) &&
			len(r.GetBodySha256()) == sha256.Size && envelopeTime(r.GetExpiresAt()) &&
			ResultFits(r.GetState(), r.GetPrimitiveStatus(), r.GetPrimitiveErrorCode())
	})
}

// ResultFits is the KeyRecord fields 5–7 rule (§4.4.1): no status while
// STARTED; SUCCEEDED or NO_CHANGE with SUCCEEDED; FAILED or TIMED_OUT with
// FAILED; an error code only with status FAILED. ROLLED_BACK, which V1
// never writes, is read with no status or FAILED (OQ39 proposal).
func ResultFits(state wardenv1.StoredState, st wardenv1.PrimitiveStatus, code wardenv1.PrimitiveErrorCode) bool {
	if code != wardenv1.PrimitiveErrorCode_PRIMITIVE_ERROR_CODE_UNSPECIFIED && st != wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED {
		return false
	}
	switch state {
	case wardenv1.StoredState_STORED_STATE_STARTED:
		return st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_UNSPECIFIED
	case wardenv1.StoredState_STORED_STATE_SUCCEEDED:
		return st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_SUCCEEDED || st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_NO_CHANGE
	case wardenv1.StoredState_STORED_STATE_FAILED:
		return st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED || st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_TIMED_OUT
	case wardenv1.StoredState_STORED_STATE_ROLLED_BACK:
		return st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_UNSPECIFIED || st == wardenv1.PrimitiveStatus_PRIMITIVE_STATUS_FAILED
	}
	return false
}

// DecodeWatermark applies §4.4.4 to the watermark's bytes: both values
// absent exactly when INITIAL, both at least 1 when ADVANCED.
func DecodeWatermark(b []byte) (*wardenv1.Watermark, error) {
	return decodeStrict(b, MaxWatermarkBytes, new(wardenv1.Watermark), func(w *wardenv1.Watermark) bool {
		at, n := w.GetCreatedAt(), w.GetEnvelopeCounter()
		switch w.GetWatermarkState() {
		case wardenv1.WatermarkState_WATERMARK_STATE_INITIAL:
			return w.GetFormatVersion() == 1 && at == 0 && n == 0
		case wardenv1.WatermarkState_WATERMARK_STATE_ADVANCED:
			return w.GetFormatVersion() == 1 && at >= 1 && n >= 1 && n <= math.MaxInt64
		}
		return false
	})
}

// Encode marshals an ActionRecord, KeyRecord or Watermark deterministically
// and refuses bytes its decoder would refuse (§4.4.3).
func Encode(m proto.Message) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("encode store record: %w", err)
	}
	switch m.(type) {
	case *wardenv1.ActionRecord:
		_, err = DecodeActionRecord(b)
	case *wardenv1.KeyRecord:
		_, err = DecodeKeyRecord(b)
	case *wardenv1.Watermark:
		_, err = DecodeWatermark(b)
	default:
		err = errors.New("not a store message")
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}
