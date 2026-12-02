// Command warden-executor is the only root process of Warden. It takes no
// arguments, reads only its fixed root-owned files and has no network
// (executor-ipc R1, R2; agent-packaging §4.7.2). It loads its start-up
// state, serves its two Unix sockets and stops on SIGTERM.
package main

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nofal82/warden-agent/internal/executor"
	"github.com/nofal82/warden-agent/internal/executor/ipcserver"
	"github.com/nofal82/warden-agent/internal/executor/primitives"
	"github.com/nofal82/warden-agent/internal/executor/resultkey"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM) // R34: SIGTERM is the stop signal
	code := run(ctx, os.Args[1:], productionPolicy(), executor.DefaultPaths(), rand.Reader)
	stop()
	os.Exit(code)
}

// productionPolicy: every executor file and directory is owned by root,
// checked from "/" down (action-envelope R10).
func productionPolicy() rootfile.Policy { return rootfile.Production() }

// run returns the exit code. It is separate from main so tests can drive
// it with a temporary root and their own uid.
func run(ctx context.Context, args []string, p rootfile.Policy, paths executor.Paths, random io.Reader) int {
	// Hardening is the first step (typed-action-catalog §4.10). On failure
	// the seed is not read (resultkey.Load refuses) and every EXECUTE is
	// refused; the executor keeps running and reports it (R29, R31).
	if err := resultkey.Harden(); err != nil {
		slog.Error("hardening failed", "err", err)
	}
	if len(args) != 0 {
		slog.Error("warden-executor takes no arguments")
		return 2
	}
	st, err := executor.Start(p, paths, random)
	if err != nil {
		slog.Error("executor not started", "err", err)
		return 1
	}
	slog.Info("executor started", "execute_allowed", st.ExecuteAllowed(), "agent_socket_allowed", st.AgentSocketAllowed())
	svc := executor.NewService(p, paths, st, time.Now, primitives.Default())
	defer svc.Close()
	go reloads(ctx, svc)
	srv := listen(p, paths.SocketDir, st)
	if srv == nil {
		<-ctx.Done() // nothing to serve: stay up and change nothing until stopped
	} else if err := srv.Serve(ctx, svc); err != nil {
		slog.Error("ipc server stopped", "err", err)
	}
	slog.Info("stop signal received; exiting")
	return 0
}

// listen prepares the socket directory and binds the sockets. Without a
// valid executor.conf only the root socket is bound, in a directory that
// is checked but not re-grouped, since socket_gid is unknown (R12, R16).
// It returns nil when no socket can be served.
func listen(p rootfile.Policy, dirPath string, st *executor.State) *ipcserver.Server {
	var dir *os.File
	var err error
	opts := ipcserver.NewOptions(0, 0, false)
	if st.Conf != nil {
		dir, err = executor.PrepareSocketDir(p, dirPath, st.Conf.SocketGID)
		opts = ipcserver.NewOptions(st.Conf.AgentUID, st.Conf.SocketGID, true)
	} else {
		dir, err = p.OpenDir(dirPath)
	}
	if err != nil {
		slog.Error("socket directory refused; serving no socket", "err", err)
		return nil
	}
	defer func() { _ = dir.Close() }() // read-only descriptor, needed only while binding
	srv, err := ipcserver.Listen(p, dir, dirPath, opts)
	if err != nil {
		slog.Error("no socket served", "err", err)
		return nil
	}
	return srv
}

// reloads re-reads the trust files on SIGHUP (action-envelope R10) and
// retries a held R34a lock every 5 s (agent-packaging §4.3).
func reloads(ctx context.Context, svc *executor.Service) {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			svc.Reload()
		case <-tick.C:
			if svc.LockPending() {
				svc.Reload()
			}
		}
	}
}
