package truststate

import (
	"errors"
	"fmt"
	"math"
	"regexp"

	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/envelope/wirescan"
)

// MaxTrustStateBytes is MAX_TRUST_STATE_BYTES (action-envelope §4.4a).
const MaxTrustStateBytes = 16384

const (
	recoveryIDLen = 24
	// MaxListEntries is the most frozen or unfrozen entries (§4.4a).
	MaxListEntries = 64
)

// playbookIDRE is the action-envelope §4.2 playbook id.
var playbookIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)

// ParseTrustState decodes the trust-state file with the strict scanner and
// applies every rule of §4.4a. A file it refuses makes the trust state
// unavailable; nothing is ever taken from a partial or default value.
func ParseTrustState(b []byte) (*wardenv1.TrustStateFile, error) {
	if len(b) > MaxTrustStateBytes {
		return nil, fmt.Errorf("trust state has %d bytes, limit %d", len(b), MaxTrustStateBytes)
	}
	ts := new(wardenv1.TrustStateFile)
	if err := wirescan.Unmarshal(b, ts); err != nil {
		return nil, fmt.Errorf("trust state: %w", err)
	}
	if reason := checkTrustState(ts); reason != "" {
		return nil, errors.New("trust state: " + reason)
	}
	return ts, nil
}

// MarshalTrustState encodes ts and refuses to return bytes that
// ParseTrustState would refuse: a writer never writes a file the executor
// would reject (§4.4a).
func MarshalTrustState(ts *wardenv1.TrustStateFile) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(ts)
	if err != nil {
		return nil, fmt.Errorf("encode trust state: %w", err)
	}
	if _, err := ParseTrustState(b); err != nil {
		return nil, err
	}
	return b, nil
}

func checkTrustState(ts *wardenv1.TrustStateFile) string {
	m := ts.GetManifest()
	rs, fs := ts.GetRecoveryState(), ts.GetFloorState()
	inRecovery := rs == wardenv1.RecoveryState_RECOVERY_STATE_PENDING || rs == wardenv1.RecoveryState_RECOVERY_STATE_CLEARED
	cleared := rs == wardenv1.RecoveryState_RECOVERY_STATE_CLEARED
	floor := fs == wardenv1.FloorState_FLOOR_STATE_FLOOR_RECORDED
	switch {
	case ts.GetFormatVersion() != 1:
		return "unknown format_version"
	case !recordOK(ts.GetKeyset(), false) || !recordOK(ts.GetCatalog(), false) || !recordOK(m, true):
		return "invalid document record"
	case rs < wardenv1.RecoveryState_RECOVERY_STATE_NO_RECOVERY || rs > wardenv1.RecoveryState_RECOVERY_STATE_CLEARED:
		return "invalid recovery_state"
	case fs != wardenv1.FloorState_FLOOR_STATE_NO_FLOOR && !floor:
		return "invalid floor_state"
	case inRecovery != (len(ts.GetRecoveryId()) == recoveryIDLen) || !inRecovery && len(ts.GetRecoveryId()) != 0:
		return "recovery_id does not match recovery_state"
	case inRecovery != (ts.GetRecoveryTime() >= 1) || ts.GetRecoveryTime() < 0:
		return "recovery_time does not match recovery_state"
	case floor != cleared:
		return "floor_state does not match recovery_state"
	case floor != (ts.GetRecoveryFloor() >= 1) || ts.GetRecoveryFloor() < 0 || floor && ts.GetRecoveryFloor() < ts.GetRecoveryTime():
		return "recovery_floor out of range"
	case m.GetSequenceState() == wardenv1.SequenceState_SEQUENCE_STATE_RECORDED &&
		m.GetHashState() == wardenv1.HashState_HASH_STATE_UNKNOWN && rs != wardenv1.RecoveryState_RECOVERY_STATE_PENDING:
		return "repaired manifest record outside a pending recovery"
	case m.GetSequenceState() == wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED && cleared:
		return "manifest none accepted with a cleared recovery"
	}
	frozen, unfrozen := ts.GetFrozen(), ts.GetUnfrozen()
	if !playbookList(len(frozen), func(i int) (string, int64) { return frozen[i].GetPlaybookId(), frozen[i].GetFrozenAt() }) ||
		!playbookList(len(unfrozen), func(i int) (string, int64) { return unfrozen[i].GetPlaybookId(), unfrozen[i].GetUnfrozenAt() }) {
		return "invalid frozen or unfrozen list"
	}
	return ""
}

// recordOK is one TrustRecord: the keyset and the catalog only RECORDED +
// KNOWN; the manifest also RECORDED + UNKNOWN and NONE_ACCEPTED + UNKNOWN.
func recordOK(r *wardenv1.TrustRecord, manifest bool) bool {
	if r == nil {
		return false
	}
	seq, hash := r.GetSequence(), r.GetHash()
	switch r.GetSequenceState() {
	case wardenv1.SequenceState_SEQUENCE_STATE_RECORDED:
		if seq < 1 || seq > math.MaxInt64 {
			return false
		}
	case wardenv1.SequenceState_SEQUENCE_STATE_NONE_ACCEPTED:
		if !manifest || seq != 0 || r.GetHashState() != wardenv1.HashState_HASH_STATE_UNKNOWN {
			return false
		}
	default:
		return false
	}
	switch r.GetHashState() {
	case wardenv1.HashState_HASH_STATE_KNOWN:
		return len(hash) == 32
	case wardenv1.HashState_HASH_STATE_UNKNOWN:
		return manifest && len(hash) == 0
	}
	return false
}

// playbookList: 0–64 entries, strictly sorted by a §4.2 playbook id, each
// time 1 … 2^63 − 1.
func playbookList(n int, entry func(int) (string, int64)) bool {
	if n > MaxListEntries {
		return false
	}
	prev := ""
	for i := range n {
		id, at := entry(i)
		if !playbookIDRE.MatchString(id) || id <= prev || at < 1 {
			return false
		}
		prev = id
	}
	return true
}
