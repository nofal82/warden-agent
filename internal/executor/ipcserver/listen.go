package ipcserver

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

// Socket file names inside the socket directory (agent-packaging R13).
const (
	agentSock = "agent.sock"
	rootSock  = "root.sock"
)

// spec is what one socket must look like once bound (R1, R13).
type spec struct {
	peer       Peer
	name       string
	umask      int
	uid, gid   uint32
	mode       uint32
	allowedUID uint32
	max        int
}

// Listen binds the agent socket (if enabled) and the root socket in dir,
// the already-checked socket directory, and checks each one. A socket that
// fails is closed and not served; it is an error only if neither is served.
func Listen(p rootfile.Policy, dir *os.File, dirPath string, o Options) (*Server, error) {
	s := &Server{opts: o}
	specs := []spec{}
	if o.agentEnabled {
		specs = append(specs, spec{PeerAgent, agentSock, 0o117, p.UID(), o.socketGID, 0o660, o.agentUID, o.maxAgent})
	}
	specs = append(specs, spec{PeerRoot, rootSock, 0o177, p.UID(), o.rootGID, 0o600, o.rootUID, o.maxRoot})
	for _, sp := range specs {
		ln, err := bind(dir, dirPath, sp)
		if err != nil {
			slog.Error("socket not served", "socket", sp.name, "err", err)
			continue
		}
		s.sockets = append(s.sockets, &socket{spec: sp, ln: ln, limits: newLimits(o.now())})
	}
	if len(s.sockets) == 0 {
		return nil, errors.New("no executor socket could be served")
	}
	s.logs = newLogBudget(o.now())
	return s, nil
}

// bind creates one socket with the umask that makes its file mode final
// at once, sets its group relative to the directory descriptor (fchown on
// a socket descriptor would change the socket inode, not the path), and
// checks the result.
func bind(dir *os.File, dirPath string, sp spec) (*net.UnixListener, error) {
	path := filepath.Join(dirPath, sp.name)
	// umask is process-wide. This is safe because Listen runs at start-up,
	// before any goroutine that creates files exists. Binding by path (not
	// by the directory descriptor) is safe because every parent directory
	// was checked to be root-owned and not writable by others, so only
	// root could swap one; the result is re-checked through the descriptor.
	old := unix.Umask(sp.umask)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	unix.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("bind %s: %w", sp.name, err)
	}
	// The path is removed by the RuntimeDirectory teardown, never by us:
	// unlinking on close could remove a file another process put there.
	ln.SetUnlinkOnClose(false)
	if err := setAndCheck(dir, ln, path, sp); err != nil {
		_ = ln.Close() // the socket is refused; the check error is what matters
		return nil, err
	}
	return ln, nil
}

func setAndCheck(dir *os.File, ln *net.UnixListener, path string, sp spec) error {
	dfd := int(dir.Fd())
	if err := unix.Fchownat(dfd, sp.name, int(sp.uid), int(sp.gid), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("fchownat %s: %w", sp.name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, sp.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("lstat %s: %w", sp.name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != sp.uid || st.Gid != sp.gid || st.Mode&0o7777 != sp.mode {
		return fmt.Errorf("%s is uid %d gid %d mode %#o, want socket %d:%d %#o", sp.name, st.Uid, st.Gid, st.Mode&0o7777, sp.uid, sp.gid, sp.mode)
	}
	raw, err := ln.SyscallConn()
	if err != nil {
		return fmt.Errorf("%s descriptor: %w", sp.name, err)
	}
	var checkErr error
	if err := raw.Control(func(fd uintptr) { checkErr = checkListener(int(fd), path) }); err != nil {
		return fmt.Errorf("%s descriptor: %w", sp.name, err)
	}
	return checkErr
}

// checkListener: an AF_UNIX stream socket bound to path, close-on-exec (R1, R2).
func checkListener(fd int, path string) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("listener fstat: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return errors.New("listener is not a socket")
	}
	typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return fmt.Errorf("listener SO_TYPE: %w", err)
	}
	if typ != unix.SOCK_STREAM {
		return errors.New("listener is not SOCK_STREAM")
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		return fmt.Errorf("listener getsockname: %w", err)
	}
	if un, ok := sa.(*unix.SockaddrUnix); !ok || un.Name != path {
		return fmt.Errorf("listener is not bound to %s", path)
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil {
		return fmt.Errorf("listener F_GETFD: %w", err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		return errors.New("listener is not close-on-exec")
	}
	return nil
}
