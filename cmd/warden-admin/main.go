package main

import (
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
func runMain(uid int, e env, args []string, stdout, stderr io.Writer) int {
	_, _, _, _, _ = uid, e, args, stdout, stderr
	return 2
}
