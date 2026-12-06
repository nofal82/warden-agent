package redact

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// cpuNow is this process's CPU time (all its threads, the garbage
// collector included), read with CLOCK_PROCESS_CPUTIME_ID. The timing
// gates measure the redactor's work with it instead of wall time: time
// spent waiting for a CPU while other processes run (a parallel fuzz job,
// a busy CI host) is not work and no longer counts, while every cycle
// the redactor and its GC spend still does (issue #102). It is at least
// as strict as the wall time of an idle machine for single-threaded code.
func cpuNow(t testing.TB) time.Duration {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &ts); err != nil {
		t.Fatalf("clock_gettime(CLOCK_PROCESS_CPUTIME_ID): %v", err)
	}
	return time.Duration(ts.Nano())
}

// cpuClock is a WithClock source that advances only with this process's
// CPU time, so the production deadline check (R36) runs unchanged but
// measures work, not waiting.
func cpuClock(t testing.TB) func() time.Time {
	return func() time.Time { return time.Unix(0, int64(cpuNow(t))) }
}
