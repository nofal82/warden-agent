package store

import (
	"errors"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
	"google.golang.org/protobuf/proto"
)

// Limits of action-envelope §4.4 and §7.
const (
	MaxRecords           = 100_000 // R26
	MaxActionRecordBytes = 512
	MaxKeyRecordBytes    = 512
	MaxWatermarkBytes    = 64
	MaxLifetime          = 600   // seconds, R15
	MaxSkew              = 60    // seconds, R16
	RetentionMargin      = 86400 // seconds, R25
	PruneInterval        = 3600  // seconds, §4.4.7
)

// ErrUnavailable is STORE_UNAVAILABLE: a directory, the watermark or a
// lookup failed other than with ENOENT, or a write failed.
var ErrUnavailable = errors.New("executor store unavailable")

// ErrExists: a record name is already used (EEXIST from the no-replace
// rename); the action is rejected as R22 says and nothing runs.
var ErrExists = errors.New("store record already exists")

var errSkeleton = errors.New("not implemented")

// Lookup is the result of reading one record.
type Lookup uint8

// Lookup results.
const (
	Absent     Lookup = iota // openat failed with ENOENT, and only then
	Found                    // the record passed every §4.4.4 check
	Unreadable               // the file exists but fails §4.4.4 (R27)
)

// Entry is one readable by-action record as R41 and R42 read it.
type Entry struct {
	RecordedAt int64
	Class      wardenv1.PrimitiveClass
	State      wardenv1.StoredState
}

// Store is an opened store: its three checked directory descriptors and
// an index of the by-action records, built at Open and kept current by
// every write.
type Store struct{}

// DecodeActionRecord applies §4.4.4 to an ActionRecord file's bytes.
func DecodeActionRecord(b []byte) (*wardenv1.ActionRecord, error) { return nil, errSkeleton }

// DecodeKeyRecord applies §4.4.4 to a KeyRecord file's bytes.
func DecodeKeyRecord(b []byte) (*wardenv1.KeyRecord, error) { return nil, errSkeleton }

// DecodeWatermark applies §4.4.4 to the watermark file's bytes.
func DecodeWatermark(b []byte) (*wardenv1.Watermark, error) { return nil, errSkeleton }

// Encode marshals an ActionRecord, KeyRecord or Watermark deterministically
// and refuses bytes its decoder would refuse (§4.4.3).
func Encode(m proto.Message) ([]byte, error) { return nil, errSkeleton }

// Name is the record file name of a field value: 64 lowercase hex
// characters of its SHA-256.
func Name(v string) string { return "" }

// Open checks envelopes/ (path), by-action/ and by-key/ (root, exactly
// 0700), removes leftover temp files and indexes the records. Any failure
// is ErrUnavailable.
func Open(p rootfile.Policy, path string) (*Store, error) { return nil, ErrUnavailable }

// Close releases the directory descriptors.
func (s *Store) Close() {}

// Watermark reads the watermark; any failure is ErrUnavailable.
func (s *Store) Watermark() (*wardenv1.Watermark, error) { return nil, ErrUnavailable }

// Action looks up the record of actionID; a non-nil error is
// ErrUnavailable.
func (s *Store) Action(actionID string) (*wardenv1.ActionRecord, Lookup, error) {
	return nil, Absent, ErrUnavailable
}

// Key looks up the record of an idempotency key; a non-nil error is
// ErrUnavailable.
func (s *Store) Key(idempotencyKey string) (*wardenv1.KeyRecord, Lookup, error) {
	return nil, Absent, ErrUnavailable
}

// Record writes the by-action record, then the by-key record, then the
// watermark (§4.4.3). A used name is ErrExists; any other failure is
// ErrUnavailable. A record that reached its final name stays.
func (s *Store) Record(actionID, idempotencyKey string, a *wardenv1.ActionRecord, k *wardenv1.KeyRecord, w *wardenv1.Watermark) error {
	return ErrUnavailable
}

// Finish moves both records of an action from STARTED to state, by-action
// first, each only after re-reading it and finding it STARTED (and, for
// by-key, naming actionID). status and code go into the KeyRecord.
func (s *Store) Finish(actionID, idempotencyKey string, state wardenv1.StoredState, status wardenv1.PrimitiveStatus, code wardenv1.PrimitiveErrorCode) error {
	return ErrUnavailable
}

// Count is R26: the larger of the by-action and by-key file counts,
// unreadable and stray entries included, temp files excluded.
func (s *Store) Count() int { return 0 }

// Unreadable is the number of entries that fail §4.4.4 or are stray
// (§4.4.5), for executor health.
func (s *Store) Unreadable() int { return 0 }

// History returns the readable by-action records of a playbook in the
// order they were recorded (recorded_at, then write order).
func (s *Store) History(playbookID string) []Entry { return nil }

// Prune removes readable records whose R25 time has passed for both now
// and the watermark (§4.4.7).
func (s *Store) Prune(now int64) error { return ErrUnavailable }
