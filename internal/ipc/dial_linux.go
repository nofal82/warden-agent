package ipc

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"golang.org/x/sys/unix"
)

// dial runs R5 (a)–(d) and returns a connection to the executor, or
// ErrUnavailable without a byte written.
func (c *Client) dial(ctx context.Context) (*net.UnixConn, error) {
	// (a) the directory, opened without following a link and checked on
	// the descriptor that is then used to reach the socket.
	dfd, err := unix.Open(c.dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: socket directory: %w", ErrUnavailable, err)
	}
	defer func() { _ = unix.Close(dfd) }()
	var st unix.Stat_t
	if err := unix.Fstat(dfd, &st); err != nil {
		return nil, fmt.Errorf("%w: socket directory: %w", ErrUnavailable, err)
	}
	if st.Uid != c.ownerUID || st.Mode&0o022 != 0 {
		return nil, fmt.Errorf("%w: socket directory not owned by root or writable by others", ErrUnavailable)
	}
	// (b) the socket file itself, never through a link.
	if err := unix.Fstatat(dfd, c.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, fmt.Errorf("%w: socket: %w", ErrUnavailable, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != c.ownerUID {
		return nil, fmt.Errorf("%w: socket is not a root-owned socket", ErrUnavailable)
	}
	// (c) connect through the checked directory descriptor.
	path := "/proc/self/fd/" + strconv.Itoa(dfd) + "/" + c.name
	if c.onDial != nil {
		c.onDial(path)
	}
	d := net.Dialer{Timeout: c.timeouts.connect}
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("%w: connect: %w", ErrUnavailable, err)
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: not a Unix connection", ErrUnavailable)
	}
	// (d) the authoritative check: the peer is root.
	if err := c.checkPeer(uc); err != nil {
		_ = uc.Close()
		return nil, err
	}
	return uc, nil
}

func (c *Client) checkPeer(uc *net.UnixConn) error {
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("%w: peer: %w", ErrUnavailable, err)
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("%w: peer: %w", ErrUnavailable, err)
	}
	if cerr != nil {
		return fmt.Errorf("%w: peer: %w", ErrUnavailable, cerr)
	}
	if cred.Uid != c.peerUID {
		return fmt.Errorf("%w: peer uid %d is not root", ErrUnavailable, cred.Uid)
	}
	return nil
}
