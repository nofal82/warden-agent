package redact

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// runDelay is the calling thread's total time spent runnable but waiting
// for a CPU: the second field of /proc/thread-self/schedstat, in
// nanoseconds (Linux, sched-stats.rst). The caller locks its goroutine to
// the thread.
func runDelay() (time.Duration, error) {
	b, err := os.ReadFile("/proc/thread-self/schedstat")
	if err != nil {
		return 0, fmt.Errorf("schedstat: %w", err)
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0, fmt.Errorf("schedstat: %d fields", len(f))
	}
	n, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("schedstat: run delay %q", f[1])
	}
	return time.Duration(n), nil
}
