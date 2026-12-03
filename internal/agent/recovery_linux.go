package agent

import "errors"

// RecoveryFile is the file in the agent state directory that keeps the
// last RecoveryKeep reported recovery IDs (agent-api R38).
const RecoveryFile = "recovery-reported"

// RecoveryKeep is how many reported recovery IDs are kept (R38).
const RecoveryKeep = 4

// RecoveryIDBytes is the length of a recovery ID (RecoveryReport field 1).
const RecoveryIDBytes = 24

// RecoveryLog is the durable record of the recovery IDs already reported.
type RecoveryLog struct{}

// OpenRecoveryLog opens the record in dir. A missing file is an empty
// record; a file that is not 0 to RecoveryKeep IDs of RecoveryIDBytes is
// treated as empty and rewritten on the next report, so a damaged record
// causes at most a repeated hint, never a missed one.
func OpenRecoveryLog(dir string) (*RecoveryLog, error) {
	return nil, errors.New("agent: not implemented")
}

// Report records id and returns true when it was not among the kept IDs,
// so the caller queues one RecoveryReport. The record is written durably
// (temp file, fsync, rename, directory fsync) before it returns true.
func (l *RecoveryLog) Report(id []byte) (bool, error) {
	return false, errors.New("agent: not implemented")
}
