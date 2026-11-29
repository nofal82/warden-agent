package executor

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

// PrepareSocketDir sets the socket directory to group gid and mode 0750 on
// its open descriptor and checks the result, before any bind (R12). If it
// fails, the caller serves no socket.
func PrepareSocketDir(p rootfile.Policy, path string, gid uint32) (*os.File, error) {
	d, err := p.OpenDir(path)
	if err != nil {
		return nil, fmt.Errorf("socket directory: %w", err)
	}
	if err := setSocketDir(d, p.UID(), gid); err != nil {
		_ = d.Close() // read-only directory descriptor; the setup error is what matters
		return nil, err
	}
	return d, nil
}

func setSocketDir(d *os.File, uid, gid uint32) error {
	fd := int(d.Fd())
	if err := unix.Fchown(fd, -1, int(gid)); err != nil {
		return fmt.Errorf("socket directory fchown: %w", err)
	}
	if err := unix.Fchmod(fd, 0o750); err != nil {
		return fmt.Errorf("socket directory fchmod: %w", err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("socket directory fstat: %w", err)
	}
	if st.Uid != uid || st.Gid != gid || st.Mode&0o7777 != 0o750 {
		return fmt.Errorf("%w: socket directory is uid %d gid %d mode %#o", rootfile.ErrUnsafe, st.Uid, st.Gid, st.Mode&0o7777)
	}
	return nil
}
