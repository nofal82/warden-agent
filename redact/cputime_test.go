package redact

import (
	"runtime"
	"testing"
	"time"
)

// The timing gates (issue #102) measure elapsed time minus the time this
// thread spent waiting for a CPU (runDelay). That is wall time with only
// the scheduler's queueing removed: every cycle the redactor spends, and
// every wait off the CPU it causes (a blocking call, a lock, a page
// fault, a garbage-collector stop), still counts, while load from other
// processes (a parallel fuzz job, a busy CI host) does not. Where the
// kernel's per-thread run delay is not available (runDelay of
// cputime_other_test.go), it is plain wall time, the gates' former
// measure.

// costOf runs f on one locked OS thread and returns its elapsed time
// minus that thread's run-queue wait.
func costOf(t testing.TB, f func()) time.Duration {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	d0, err := runDelay()
	if err != nil {
		t.Fatalf("run delay: %v", err)
	}
	start := time.Now()
	f()
	el := time.Since(start)
	d1, err := runDelay()
	if err != nil {
		t.Fatalf("run delay: %v", err)
	}
	return el - (d1 - d0)
}

// loadFreeClock is a WithClock source for one Redact call made while the
// calling goroutine is locked to its thread (withLockedThread): the real
// clock minus that thread's run-queue wait since the clock was made, so
// the production deadline check (R36) runs unchanged on the same measure
// as costOf. It panics on a read error (it runs inside the redactor, on
// the test goroutine).
func loadFreeClock() func() time.Time {
	base := time.Now()
	d0, err := runDelay()
	if err != nil {
		panic("run delay: " + err.Error())
	}
	return func() time.Time {
		d, err := runDelay()
		if err != nil {
			panic("run delay: " + err.Error())
		}
		return base.Add(time.Since(base) - (d - d0))
	}
}

// withLockedThread runs f with the calling goroutine locked to its thread,
// so a per-thread run delay read inside f is this goroutine's.
func withLockedThread(f func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	f()
}

// TestCostCountsBlocking: the gates' measure still counts a wait off the
// CPU (here a sleep standing in for a blocking call or a lock), so moving
// off wall time hides no stall in the redactor (issue #102 security
// review).
func TestCostCountsBlocking(t *testing.T) {
	t.Parallel()
	const block = 60 * time.Millisecond
	if el := costOf(t, func() { time.Sleep(block) }); el < block-5*time.Millisecond {
		t.Fatalf("a %v block measured %v: blocking is not counted", block, el)
	}
}
