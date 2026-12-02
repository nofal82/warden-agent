package primitives

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// SystemctlPath is the fixed systemctl binary (typed-action-catalog §4.7).
const SystemctlPath = "/usr/bin/systemctl"

// MaxChildOutput is MAX_CHILD_OUTPUT per stream (§7).
const MaxChildOutput = 64 << 10

// ErrUntrusted is an R8 refusal: the binary was not started.
var ErrUntrusted = errors.New("binary untrusted (typed-action-catalog R8)")

// Output is what one program run returned.
type Output struct {
	Stdout    []byte
	Exit      int
	Truncated bool
}

// Runner starts one fixed program with an argument slice. An error means
// it did not start, or was killed at the context deadline.
type Runner interface {
	Run(ctx context.Context, args ...string) (Output, error)
}

// Binary is a fixed absolute binary (R7), checked under R8 before every
// start and run under R9 and R10. Owner is 0 outside tests.
type Binary struct {
	Path  string
	Owner uint32
}

// Run is R7–R10: the R8 check, then the program with the fixed
// environment, /dev/null as standard input, its own process group and
// directory /, each output stream capped, and the whole group killed at
// the deadline.
func (b Binary) Run(ctx context.Context, args ...string) (Output, error) {
	if err := b.trusted(); err != nil {
		return Output{}, err
	}
	cmd := exec.CommandContext(ctx, b.Path, args...) // #nosec G204 -- fixed path, validated arguments (R7)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	var out, errOut capped
	cmd.Stdout, cmd.Stderr = &out, &errOut // a nil Stdin is /dev/null
	err := cmd.Run()
	if ctx.Err() != nil {
		return Output{}, ctx.Err()
	}
	res := Output{Stdout: out.b.Bytes(), Truncated: out.cut || errOut.cut}
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		res.Exit = exit.ExitCode()
	case err != nil:
		return Output{}, fmt.Errorf("start %s: %w", b.Path, err)
	}
	return res, nil
}

// trusted is R8: a regular ELF file (no #! script) owned by Owner and not
// group- or other-writable, under directories owned by root or Owner that
// are not group- or other-writable. The path is never followed through a
// symlink. exec then starts the same path: replacing the file in between
// needs root (or Owner) write access to it or its directories, which this
// check has just shown nobody else has.
func (b Binary) trusted() error {
	if !filepath.IsAbs(b.Path) {
		return ErrUntrusted
	}
	f, err := os.OpenFile(b.Path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUntrusted, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !b.owned(fi) {
		return ErrUntrusted
	}
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil || !bytes.Equal(magic, []byte("\x7fELF")) {
		return ErrUntrusted
	}
	for d := filepath.Dir(b.Path); ; d = filepath.Dir(d) {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() || !b.owned(fi) {
			return ErrUntrusted
		}
		if d == "/" {
			return nil
		}
	}
}

func (b Binary) owned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == b.Owner || st.Uid == 0) && fi.Mode().Perm()&0o022 == 0
}

// capped keeps the first MaxChildOutput bytes and discards the rest.
type capped struct {
	b   bytes.Buffer
	cut bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := MaxChildOutput - c.b.Len(); len(p) > room {
		c.b.Write(p[:max(room, 0)])
		c.cut = true
		return len(p), nil
	}
	return c.b.Write(p)
}
