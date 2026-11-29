package ipcserver

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Request is one validated request handed to the Handler.
type Request struct {
	Peer    Peer
	Type    Type
	Payload []byte
	UID     uint32
	PID     int32
}

// Handler builds the replies; the server owns framing, order and limits.
type Handler interface {
	// ResultKeyAvailable is false while outcomes cannot be signed (R31).
	ResultKeyAvailable() bool
	// AcquireExecute takes the single execution slot (R26).
	AcquireExecute() (release func(), ok bool)
	// Early builds the signed reply for a request refused before its
	// payload is read (R10, R12).
	Early(peer Peer, t Type, why Early) ([]byte, error)
	// Dispatch builds the reply payload for a request (R9).
	Dispatch(ctx context.Context, r Request) ([]byte, error)
}

type socket struct {
	spec   spec
	ln     *net.UnixListener
	limits *limits
	open   atomic.Int32
}

// Server serves the bound sockets.
type Server struct {
	opts     Options
	sockets  []*socket
	logs     *logBudget
	stopping atomic.Bool
	conns    sync.WaitGroup
}

// Serving reports which sockets passed their checks.
func (s *Server) Serving() (agent, root bool) {
	for _, so := range s.sockets {
		agent = agent || so.spec.peer == PeerAgent
		root = root || so.spec.peer == PeerRoot
	}
	return agent, root
}

func nextPause(d time.Duration) time.Duration {
	if d == 0 {
		return 5 * time.Millisecond
	}
	return min(2*d, time.Second)
}

// Serve runs one accept loop per socket until ctx is done, then closes the
// listeners and waits for connections in progress to finish (R49).
func (s *Server) Serve(ctx context.Context, h Handler) error {
	var loops sync.WaitGroup
	for _, so := range s.sockets {
		loops.Add(1)
		go func() { defer loops.Done(); s.accept(ctx, so, h) }()
	}
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for done := false; !done; {
		select {
		case <-ctx.Done():
			done = true
		case <-tick.C:
			s.logs.flush(s.opts.now()) // R48: one summary line per minute
		}
	}
	s.stopping.Store(true)
	for _, so := range s.sockets {
		_ = so.ln.Close() // ends the accept loop; nothing to report on a closing listener
	}
	loops.Wait()
	s.conns.Wait()
	s.logs.flush(s.opts.now().Add(time.Minute)) // report drops left at stop
	return nil
}

// accept never blocks on a cap, a lock or a request (R27).
func (s *Server) accept(ctx context.Context, so *socket, h Handler) {
	var pause time.Duration
	for {
		c, err := so.ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of descriptors or memory: back off instead of spinning,
			// and log inside the R48 budget (5 ms doubling to 1 s).
			pause = nextPause(pause)
			s.logs.event(s.opts.now(), "ACCEPT_FAILED", 0, 0, 0, 0)
			time.Sleep(pause)
			continue
		}
		pause = 0
		start := time.Now() // deadlines are wall-clock; opts.now drives buckets and logs
		cred, ok := peerCred(c)
		if !ok {
			cred = &unix.Ucred{} // logged as uid 0 pid 0: credentials unreadable
		}
		if !ok || cred.Uid != so.spec.allowedUID {
			s.logs.event(s.opts.now(), "PEER_REFUSED", cred.Uid, cred.Pid, 0, 0)
			_ = c.Close() // R4: closed without a byte written
			continue
		}
		if int(so.open.Add(1)) > so.spec.max {
			so.open.Add(-1)
			s.logs.event(s.opts.now(), "CONNECTION_CAP", cred.Uid, cred.Pid, 0, 0)
			_ = c.Close() // R27: over the cap, closed without a byte written
			continue
		}
		s.conns.Add(1)
		go func() {
			defer s.conns.Done()
			defer so.open.Add(-1)
			defer func() { _ = c.Close() }() // R7: one reply, then close
			s.serveConn(ctx, so, h, c, cred, start)
		}()
	}
}

func peerCred(c *net.UnixConn) (*unix.Ucred, bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil || credErr != nil {
		return nil, false
	}
	return cred, true
}

// serveConn runs the R16 steps after the peer check, in order.
func (s *Server) serveConn(ctx context.Context, so *socket, h Handler, c *net.UnixConn, cred *unix.Ucred, start time.Time) {
	var hb [headerLen]byte
	if c.SetReadDeadline(start.Add(s.opts.header)) != nil {
		return
	}
	if _, err := io.ReadFull(c, hb[:]); err != nil {
		s.logs.event(s.opts.now(), "HEADER_TIMEOUT", cred.Uid, cred.Pid, 0, 0)
		return
	}
	hd, ok := parseHeader(hb)
	refuse := func(code wardenv1.IpcRefusalCode, reason string) {
		s.logs.event(s.opts.now(), reason, cred.Uid, cred.Pid, hd.typ, hd.length)
		if out, ok := refusal(code); ok {
			s.write(c, cred, hd, out)
		}
	}
	switch {
	case !ok:
		refuse(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_FRAME_INVALID, "FRAME_INVALID")
		return
	case !so.limits.allow(hd.typ, s.opts.now()):
		refuse(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_THROTTLED, "THROTTLED")
		return
	case s.stopping.Load():
		refuse(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN, "SHUTTING_DOWN")
		return
	}
	if hd.typ == TypeExecute {
		if !h.ResultKeyAvailable() {
			refuse(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_RESULT_KEY_UNAVAILABLE, "RESULT_KEY_UNAVAILABLE")
			return
		}
		release, ok := h.AcquireExecute()
		if !ok {
			refuse(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_BUSY, "BUSY")
			return
		}
		defer release()
	}
	if early, done := s.checkTypeAndLength(so, hd, refuse); done {
		return
	} else if early != 0 {
		s.reply(c, cred, hd, func() ([]byte, error) { return h.Early(so.spec.peer, hd.typ, early) })
		return
	}
	payload := make([]byte, hd.length) // allocated only after every length check (§7)
	if c.SetReadDeadline(time.Now().Add(s.opts.payload)) != nil {
		return
	}
	if _, err := io.ReadFull(c, payload); err != nil {
		s.logs.event(s.opts.now(), "PAYLOAD_TIMEOUT", cred.Uid, cred.Pid, hd.typ, hd.length)
		return
	}
	// R14: nothing after the payload is read. R49: a stop that came while
	// the payload was read refuses it before dispatch.
	if s.stopping.Load() {
		refuse(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_SHUTTING_DOWN, "SHUTTING_DOWN")
		return
	}
	req := Request{Peer: so.spec.peer, Type: hd.typ, Payload: payload, UID: cred.Uid, PID: cred.Pid}
	// R49: a dispatched request finishes even after a stop signal, so the
	// stop does not cancel it; the primitive's own timeout bounds it.
	s.reply(c, cred, hd, func() ([]byte, error) { return h.Dispatch(context.WithoutCancel(ctx), req) })
}

// checkTypeAndLength is the R10 peer-type check and the R12 length checks.
// done means a refusal was written; a non-zero Early means a signed reply
// is due without reading the payload.
func (s *Server) checkTypeAndLength(so *socket, hd header, refuse func(wardenv1.IpcRefusalCode, string)) (Early, bool) {
	if hd.typ == TypeStatus {
		return 0, false
	}
	r := rules[hd.typ]
	allowed := (so.spec.peer == PeerAgent && r.agent) || (so.spec.peer == PeerRoot && r.root)
	if !allowed {
		if so.spec.peer == PeerAgent && hd.typ == TypeInstallKeysetWithMinimum {
			return EarlyAgentKeysetWithMinimum, false
		}
		refuse(wardenv1.IpcRefusalCode_IPC_REFUSAL_CODE_PEER_NOT_ALLOWED, "PEER_NOT_ALLOWED")
		return 0, true
	}
	switch {
	case hd.typ == TypeExecute && hd.length == 0:
		return EarlyMalformed, false
	case hd.typ == TypeExecute && hd.length > r.max:
		return EarlyOversized, false
	case hd.length < r.min || hd.length > r.max:
		return EarlyDocInvalid, false
	}
	return 0, false
}

// reply writes the Handler's payload as reply type t|0x80; a Handler error
// or an oversized payload closes the connection with no reply. The error
// text is never logged: before the signature check it could carry decoded
// peer data (R48 allows reason, uid, pid, type and length only).
func (s *Server) reply(c *net.UnixConn, cred *unix.Ucred, hd header, build func() ([]byte, error)) {
	payload, err := build()
	if err != nil {
		s.logs.event(s.opts.now(), "REPLY_NOT_BUILT", cred.Uid, cred.Pid, hd.typ, hd.length)
		return
	}
	out, ok := replyFrame(byte(hd.typ)|0x80, payload)
	if !ok {
		s.logs.event(s.opts.now(), "REPLY_TOO_LARGE", cred.Uid, cred.Pid, hd.typ, hd.length)
		return
	}
	s.write(c, cred, hd, out)
}

func (s *Server) write(c *net.UnixConn, cred *unix.Ucred, hd header, out []byte) {
	if c.SetWriteDeadline(time.Now().Add(s.opts.write)) != nil {
		return
	}
	if _, err := c.Write(out); err != nil {
		s.logs.event(s.opts.now(), "WRITE_FAILED", cred.Uid, cred.Pid, hd.typ, hd.length)
	}
}
