package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(runMain(os.Getuid(), os.Args[1:], os.Stderr))
}

// runMain is main without the process. R18: any uid other than 0 refuses
// before an input is read. This build has the trust chain only (#108
// part 1a-i); install itself arrives with the local checks (1a-ii).
func runMain(uid int, args []string, stderr io.Writer) int {
	if uid != 0 {
		_, _ = fmt.Fprintln(stderr, "warden-admin: must run as root (uid 0); nothing was read or written")
		return 1
	}
	_ = args
	_, _ = fmt.Fprintln(stderr, "warden-admin: install is not available in this build; nothing was read or written")
	return 2
}
