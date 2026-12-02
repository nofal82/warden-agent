package store

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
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

const watermarkName = "watermark"

// ErrUnavailable is STORE_UNAVAILABLE: a directory, the watermark or a
// lookup failed other than with ENOENT, or a write failed.
var ErrUnavailable = errors.New("executor store unavailable")

// ErrExists: a record name is already used (EEXIST from the no-replace
// rename); the action is rejected as R22 says and nothing runs.
// ErrKeyExists is the by-key case and matches ErrExists too.
var (
	ErrExists    = errors.New("store record already exists")
	ErrKeyExists = fmt.Errorf("by-key: %w", ErrExists)
)

var errNotStarted = errors.New("state update refused: invalid result, or not this action's STARTED record; left as it is")

// Test seams for fault injection; production values only.
var (
	renameNoReplace = func(olddirfd int, old string, newdirfd int, new string) error {
		return unix.Renameat2(olddirfd, old, newdirfd, new, unix.RENAME_NOREPLACE)
	}
	syncFile = func(f *os.File) error { return f.Sync() }
)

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

type indexed struct {
	name string
	Entry
}

// Store is an opened store: its three checked directory descriptors and
// an index of the by-action records, built at Open and kept current by
// every write.
type Store struct {
	uid           uint32
	env, act, key *os.File
	files         [2]int // record files in by-action/, by-key/
	bad           int
	index         map[string][]indexed // by playbook_id
}

func unavailable(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// Open checks envelopes/ (path, in a root 0700 directory), by-action/ and
// by-key/ (root, exactly 0700), removes leftover temp files and indexes the
// records. Any failure is ErrUnavailable.
func Open(p rootfile.Policy, path string) (*Store, error) {
	parent, err := p.OpenDir(filepath.Dir(path))
	if err != nil {
		return nil, unavailable(err)
	}
	defer func() { _ = parent.Close() }() // read-only descriptor
	s := &Store{uid: p.UID()}
	if _, ok := s.owned(int(parent.Fd()), unix.S_IFDIR, 0o700); !ok {
		return nil, unavailable(errors.New("state directory is not root 0700"))
	}
	s.env, err = s.subdir(parent, filepath.Base(path))
	if err == nil {
		s.act, err = s.subdir(s.env, "by-action")
	}
	if err == nil {
		s.key, err = s.subdir(s.env, "by-key")
	}
	if err == nil {
		err = unix.Unlinkat(int(s.env.Fd()), watermarkName+".tmp", 0)
		if errors.Is(err, unix.ENOENT) {
			err = nil
		}
	}
	if err == nil {
		err = s.scan(nil, true)
	}
	if err != nil {
		s.Close()
		return nil, unavailable(err)
	}
	return s, nil
}

// Close releases the directory descriptors.
func (s *Store) Close() {
	for _, f := range []*os.File{s.env, s.act, s.key} {
		if f != nil {
			_ = f.Close() // read-only directory descriptor
		}
	}
}

func (s *Store) subdir(at *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(at.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	if _, ok := s.owned(fd, unix.S_IFDIR, 0o700); !ok {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a root directory with mode 0700", name)
	}
	return f, nil
}

// owned is the §4.4.2 check on an open descriptor: type, owner, exact mode
// bits and, for a file, one link.
func (s *Store) owned(fd int, typ, mode uint32) (unix.Stat_t, bool) {
	var st unix.Stat_t
	err := unix.Fstat(fd, &st)
	return st, err == nil && st.Mode&unix.S_IFMT == typ && st.Uid == s.uid && st.Mode&0o7777 == mode &&
		(typ == unix.S_IFDIR || st.Nlink == 1)
}

// read opens name relative to d. Absent is ENOENT only; any other open
// error is ErrUnavailable; a file that fails a check after opening is
// Unreadable. The bytes are read once, at most limit + 1 of them.
func (s *Store) read(d *os.File, name string, limit int) ([]byte, Lookup, error) {
	fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, Absent, nil
	} else if err != nil { // never "absent" (§4.4.4)
		return nil, Unreadable, unavailable(fmt.Errorf("open %s: %w", name, err))
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }() // read-only
	if st, ok := s.owned(fd, unix.S_IFREG, 0o600); !ok || st.Size > int64(limit) {
		return nil, Unreadable, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return b, Unreadable, nil
	}
	return b, Found, nil
}

// lookup reads and decodes one file; an Unreadable one is logged by class,
// name and the hash of what was read, never its content (R31).
func lookup[M any](s *Store, d *os.File, name string, limit int, dec func([]byte) (M, error)) (M, Lookup, error) {
	var zero M
	b, l, err := s.read(d, name, limit)
	if l == Found {
		m, derr := dec(b)
		if derr == nil {
			return m, Found, nil
		}
		l = Unreadable
	}
	if l == Unreadable && err == nil {
		sum := sha256.Sum256(b)
		slog.Error("unreadable store record; treated as used", "dir", d.Name(), "name", name, "sha256", sum[:], "read", len(b))
	}
	return zero, l, err
}

// Watermark reads the watermark; any failure is ErrUnavailable.
func (s *Store) Watermark() (*wardenv1.Watermark, error) {
	w, l, err := lookup(s, s.env, watermarkName, MaxWatermarkBytes, DecodeWatermark)
	if l != Found {
		return nil, unavailable(errors.Join(errors.New("watermark missing or unreadable"), err))
	}
	return w, nil
}

// Action looks up the record of actionID; a non-nil error is
// ErrUnavailable.
func (s *Store) Action(actionID string) (*wardenv1.ActionRecord, Lookup, error) {
	return lookup(s, s.act, Name(actionID), MaxActionRecordBytes, DecodeActionRecord)
}

// Key looks up the record of an idempotency key; a non-nil error is
// ErrUnavailable.
func (s *Store) Key(idempotencyKey string) (*wardenv1.KeyRecord, Lookup, error) {
	sum := sha256.Sum256([]byte(idempotencyKey))
	return s.KeyByHash(sum[:])
}

// KeyByHash looks up a by-key record by the key's SHA-256, as an
// ActionRecord names it (field 2).
func (s *Store) KeyByHash(sum []byte) (*wardenv1.KeyRecord, Lookup, error) {
	return lookup(s, s.key, hex.EncodeToString(sum), MaxKeyRecordBytes, DecodeKeyRecord)
}

// write puts m at name in d: <name>.tmp created O_EXCL, fsynced, moved into
// place (no-replace for a new record, a rename over it for an update),
// then the directory fsynced. On failure the temp file is removed.
func (s *Store) write(d *os.File, name string, b []byte, replace bool) error {
	dfd, tmp := int(d.Fd()), name+".tmp"
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return unavailable(fmt.Errorf("create %s: %w", tmp, err))
	}
	f := os.NewFile(uintptr(fd), tmp)
	if err = unix.Fchmod(fd, 0o600); err == nil { // exact mode, whatever the umask
		_, err = f.Write(b)
	}
	if err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && replace {
		err = unix.Renameat(dfd, tmp, dfd, name)
	} else if err == nil {
		err = renameNoReplace(dfd, tmp, dfd, name) // EINVAL/ENOSYS: no fallback
	}
	if err != nil {
		_ = unix.Unlinkat(dfd, tmp, 0) // best effort; removed at the next start too
		if !replace && errors.Is(err, unix.EEXIST) {
			return ErrExists
		}
		return unavailable(fmt.Errorf("write %s: %w", name, err))
	}
	return unavailable(syncFile(d))
}

// Record writes the by-action record, then the by-key record, then the
// watermark (§4.4.3). A used name is ErrExists (ErrKeyExists for by-key);
// any other failure is ErrUnavailable. A record that reached its final
// name stays, so the action stays recorded.
func (s *Store) Record(actionID, idempotencyKey string, a *wardenv1.ActionRecord, k *wardenv1.KeyRecord, w *wardenv1.Watermark) error {
	if w.GetWatermarkState() != wardenv1.WatermarkState_WATERMARK_STATE_ADVANCED {
		return unavailable(errors.New("the executor writes only an ADVANCED watermark"))
	}
	var bs [3][]byte
	for i, m := range []proto.Message{a, k, w} {
		var err error
		if bs[i], err = Encode(m); err != nil { // nothing is written unless all three are valid
			return unavailable(err)
		}
	}
	name := Name(actionID)
	if err := s.write(s.act, name, bs[0], false); err != nil {
		return err
	}
	s.files[0]++
	s.add(name, a)
	if err := s.write(s.key, Name(idempotencyKey), bs[1], false); errors.Is(err, ErrExists) {
		return ErrKeyExists
	} else if err != nil {
		return err
	}
	s.files[1]++
	return s.write(s.env, watermarkName, bs[2], true)
}

// Finish moves both records of an action from STARTED to state, by-action
// first, each only after re-reading it and finding it STARTED (and, for
// by-key, naming actionID). status and code go into the KeyRecord.
func (s *Store) Finish(actionID, idempotencyKey string, state wardenv1.StoredState, status wardenv1.PrimitiveStatus, code wardenv1.PrimitiveErrorCode) error {
	if state == wardenv1.StoredState_STORED_STATE_STARTED || !ResultFits(state, status, code) {
		return errNotStarted
	}
	a, l, err := s.Action(actionID)
	if err != nil {
		return err
	} else if l != Found || a.GetState() != wardenv1.StoredState_STORED_STATE_STARTED {
		return errNotStarted
	}
	a.State = state
	if err := s.rewrite(s.act, Name(actionID), a); err != nil {
		return err
	}
	for i, e := range s.index[a.GetPlaybookId()] {
		if e.name == Name(actionID) {
			s.index[a.GetPlaybookId()][i].State = state
		}
	}
	k, l, err := s.Key(idempotencyKey)
	if err != nil {
		return err
	} else if l != Found || k.GetState() != wardenv1.StoredState_STORED_STATE_STARTED || k.GetActionId() != actionID {
		return errNotStarted
	}
	k.State, k.PrimitiveStatus, k.PrimitiveErrorCode = state, status, code
	return s.rewrite(s.key, Name(idempotencyKey), k)
}

func (s *Store) rewrite(d *os.File, name string, m proto.Message) error {
	b, err := Encode(m)
	if err != nil {
		return unavailable(err)
	}
	return s.write(d, name, b, true)
}

func (s *Store) add(name string, a *wardenv1.ActionRecord) {
	id := a.GetPlaybookId()
	s.index[id] = append(s.index[id], indexed{name, Entry{a.GetRecordedAt(), a.GetPrimitiveClass(), a.GetState()}})
}

// Count is R26: the larger of the by-action and by-key file counts,
// unreadable and stray entries included, temp files excluded.
func (s *Store) Count() int { return max(s.files[0], s.files[1]) }

// Unreadable is the number of entries that fail §4.4.4 or are stray
// (§4.4.5), as of the last scan, for executor health.
func (s *Store) Unreadable() int { return s.bad }

// Playbooks returns the playbook_id of every readable by-action record,
// sorted.
func (s *Store) Playbooks() []string { return slices.Sorted(maps.Keys(s.index)) }

// History returns the readable by-action records of a playbook ordered by
// recorded_at, ties in write order.
func (s *Store) History(playbookID string) []Entry {
	out := make([]Entry, 0, len(s.index[playbookID]))
	for _, e := range s.index[playbookID] {
		out = append(out, e.Entry)
	}
	slices.SortStableFunc(out, func(a, b Entry) int { return cmp.Compare(a.RecordedAt, b.RecordedAt) })
	return out
}

// Prune removes readable records whose R25 time has passed for both now
// and the watermark (§4.4.7); unreadable and stray entries stay.
func (s *Store) Prune(now int64) error {
	w, err := s.Watermark()
	if err != nil {
		return err
	}
	return s.scan(func(expires int64) bool {
		keep := expires + MaxLifetime + MaxSkew + RetentionMargin
		return now > keep && w.GetCreatedAt() > keep
	}, false)
}

// scan recounts both directories and rebuilds the index. cleanTmp removes
// leftover temp files (at Open, under the lock); prunable, when set,
// selects readable records to remove.
func (s *Store) scan(prunable func(expires int64) bool, cleanTmp bool) error {
	s.files, s.bad, s.index = [2]int{}, 0, map[string][]indexed{}
	for i, d := range []*os.File{s.act, s.key} {
		if _, err := d.Seek(0, io.SeekStart); err != nil {
			return unavailable(err)
		}
		names, err := d.Readdirnames(-1)
		if err != nil {
			return unavailable(err)
		}
		removed := false
		for _, n := range names {
			if base, tmp := strings.CutSuffix(n, ".tmp"); tmp && hexRE.MatchString(base) {
				if cleanTmp && unix.Unlinkat(int(d.Fd()), n, 0) == nil {
					removed = true
				} else if cleanTmp {
					s.bad++ // a directory with a temp name: stray
				}
				continue
			}
			s.files[i]++
			expires, a, ok := s.readAt(i, d, n)
			switch {
			case !ok:
				s.bad++
			case prunable != nil && prunable(expires):
				if err := unix.Unlinkat(int(d.Fd()), n, 0); err != nil {
					return unavailable(err)
				}
				s.files[i]--
				removed = true
			case a != nil:
				s.add(n, a)
			}
		}
		if removed {
			if err := syncFile(d); err != nil {
				return unavailable(err)
			}
		}
	}
	return nil
}

// readAt decodes one directory entry during a scan; a stray name, a
// subdirectory or any failure is not ok.
func (s *Store) readAt(i int, d *os.File, name string) (int64, *wardenv1.ActionRecord, bool) {
	if !hexRE.MatchString(name) {
		return 0, nil, false
	}
	if i == 0 {
		a, l, _ := lookup(s, d, name, MaxActionRecordBytes, DecodeActionRecord)
		return a.GetExpiresAt(), a, l == Found
	}
	k, l, _ := lookup(s, d, name, MaxKeyRecordBytes, DecodeKeyRecord)
	return k.GetExpiresAt(), nil, l == Found
}
