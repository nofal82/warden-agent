// Command warden-executor is the only root process of Warden. It takes no
// arguments, reads only its fixed root-owned files and has no network
// (executor-ipc R1, R2; agent-packaging §4.7.2). The IPC server is added in
// issue #75; until then it loads its start-up state and waits for a stop
// signal.
package main

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/nofal82/warden-agent/internal/executor"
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
func productionPolicy() rootfile.Policy { return rootfile.Policy{UID: 0, Top: "/"} }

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
	if st.Conf != nil {
		dir, err := executor.PrepareSocketDir(p, paths.SocketDir, st.Conf.SocketGID)
		if err != nil {
			slog.Error("socket directory refused; serving no socket", "err", err)
		} else {
			defer func() { _ = dir.Close() }() // read-only descriptor
		}
	}
	slog.Info("executor started", "execute_allowed", st.ExecuteAllowed(), "agent_socket_allowed", st.AgentSocketAllowed())
	<-ctx.Done()
	slog.Info("stop signal received; exiting")
	return 0
}
