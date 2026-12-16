package main

import (
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"
)

func main() {
	e := env{root: "/", now: time.Now, arch: runtime.GOARCH, outboxFS: statOutboxFS, homeWritable: homeWritable, rand: rand.Reader}
	os.Exit(runMain(os.Getuid(), e, os.Args[1:], os.Stdout, os.Stderr))
}

// runMain is main without the process: uid is the real uid. R18: any uid
// other than 0 refuses before an input is read.
// Exit codes: 0 installed; 1 refused, or stopped part-way (R33); 2 usage.
func runMain(uid int, e env, args []string, stdout, stderr io.Writer) int {
	if uid != 0 {
		_, _ = fmt.Fprintln(stderr, "warden-admin: must run as root (uid 0); nothing was read or written")
		return 1
	}
	if len(args) == 0 || args[0] != "install" {
		_, _ = fmt.Fprintln(stderr, "usage: warden-admin install --enrollment-bundle <file> --install-bundle <dir> --root-key-fingerprint <hex64> --min-keyset-sequence <n> --min-catalog-sequence <n> --min-release-sequence <n>")
		return 2
	}
	if err := install(e, args[1:], stdout, stderr); err != nil {
		return 1
	}
	return 0
}
