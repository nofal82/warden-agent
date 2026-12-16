package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"
)

func main() {
	e := env{root: "/", now: time.Now, arch: runtime.GOARCH, outboxFS: statOutboxFS, homeWritable: homeWritable}
	os.Exit(runMain(os.Getuid(), e, os.Args[1:], os.Stdout, os.Stderr))
}

// runMain is main without the process: uid is the real uid. R18: any uid
// other than 0 refuses before an input is read.
// Exit codes: 0 never in this build; 1 refused; 2 usage; 3 every check
// passed but phase B is not built (#108 part 1b).
func runMain(uid int, e env, args []string, stdout, stderr io.Writer) int {
	if uid != 0 {
		_, _ = fmt.Fprintln(stderr, "warden-admin: must run as root (uid 0); nothing was read or written")
		return 1
	}
	if len(args) == 0 || args[0] != "install" {
		_, _ = fmt.Fprintln(stderr, "usage: warden-admin install --enrollment-bundle <file> --install-bundle <dir> --root-key-fingerprint <hex64> --min-keyset-sequence <n> --min-catalog-sequence <n> --min-release-sequence <n>")
		return 2
	}
	_ = stdout // phase B (1b) prints the result-key fingerprint and the root steps (R27)
	if err := install(e, args[1:], stdout, stderr); errors.Is(err, errPhaseB) {
		return 3
	}
	return 1
}
