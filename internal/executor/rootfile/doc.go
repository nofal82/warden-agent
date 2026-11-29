// Package rootfile opens the executor's root-owned files and directories
// under the file rules of action-envelope R10 and executor-ipc R29.
//
// Every path is walked one component at a time from a fixed top directory
// with O_NOFOLLOW, and every directory and the file itself are checked with
// fstat on the open descriptor. A symlink anywhere, a directory or file not
// owned by root, or one that others could write, is refused. Checking the
// descriptor that is then read closes the gap between check and use.
package rootfile
