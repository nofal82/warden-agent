package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// RecoveryFile is the file in the agent state directory that keeps the
// last RecoveryKeep reported recovery IDs (agent-api R38).
const RecoveryFile = "recovery-reported"

// RecoveryKeep is how many reported recovery IDs are kept (R38).
const RecoveryKeep = 4

// RecoveryIDBytes is the length of a recovery ID (RecoveryReport field 1).
const RecoveryIDBytes = 24

// RecoveryLog is the durable record of the recovery IDs already reported.
type RecoveryLog struct {
	mu  sync.Mutex
	dir string
	ids [][]byte // oldest first
}

// OpenRecoveryLog opens the record in dir. A missing file is an empty
// record; a file that is not 0 to RecoveryKeep IDs of RecoveryIDBytes is
// treated as empty and rewritten on the next report, so a damaged record
// causes at most a repeated hint, never a missed one.
func OpenRecoveryLog(dir string) (*RecoveryLog, error) {
	l := &RecoveryLog{dir: dir}
	b, err := readNoFollow(filepath.Join(dir, RecoveryFile), RecoveryKeep*RecoveryIDBytes+1)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return l, nil
	case err != nil:
		return nil, fmt.Errorf("agent: recovery record: %w", err)
	}
	if len(b)%RecoveryIDBytes != 0 || len(b) > RecoveryKeep*RecoveryIDBytes {
		return l, nil
	}
	for i := 0; i < len(b); i += RecoveryIDBytes {
		l.ids = append(l.ids, bytes.Clone(b[i:i+RecoveryIDBytes]))
	}
	return l, nil
}

// Report records id and returns true when it was not among the kept IDs,
// so the caller queues one RecoveryReport. The record is written durably
// (temp file, fsync, rename, directory fsync) before it returns true.
func (l *RecoveryLog) Report(id []byte) (bool, error) {
	if len(id) != RecoveryIDBytes {
		return false, fmt.Errorf("agent: recovery ID of %d bytes", len(id))
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range l.ids {
		if bytes.Equal(k, id) {
			return false, nil
		}
	}
	ids := append(l.ids, bytes.Clone(id))
	if len(ids) > RecoveryKeep {
		ids = ids[len(ids)-RecoveryKeep:]
	}
	// Kept in memory even when the write fails, so a failing disk causes
	// at most one repeat after a restart, not one per status.
	l.ids = ids
	if err := writeDurable(l.dir, RecoveryFile, bytes.Join(ids, nil)); err != nil {
		return true, err
	}
	return true, nil
}

// readNoFollow reads at most limit bytes of path, refusing a symbolic
// link at the last element.
func readNoFollow(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0) // #nosec G304 -- fixed name in the agent's own state directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, limit))
}

// writeDurable replaces dir/name with b: temp file, fsync, rename, then
// fsync of the directory.
func writeDurable(dir, name string, b []byte) error {
	f, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	d, err := os.Open(dir) // #nosec G304 -- the agent's own state directory
	if err != nil {
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("agent: %s: %w", name, err)
	}
	return nil
}
