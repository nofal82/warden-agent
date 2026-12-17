package agent

import (
	"context"
	"log/slog"
	"path"
	"sync"

	"github.com/nofal82/warden-agent/internal/agent/advisory"
	"github.com/nofal82/warden-agent/internal/identity"
	"github.com/nofal82/warden-agent/internal/ipc"
)

// bundleManifestPath is the public file the installer writes, untrusted,
// from the enrollment bundle (agent-identity §4.7, agent-packaging R22).
var bundleManifestPath = path.Join(identity.ConfigDir, "bundle-manifest")

// ManifestInstaller is the INSTALL_MANIFEST step of the IPC client.
type ManifestInstaller interface {
	InstallManifest(ctx context.Context, doc []byte) (ipc.Reply, error)
}

// handBundleManifest is signing-and-updates R33: when the STATUS sent at
// agent start reports the manifest as "none accepted", the bundle manifest
// is handed to the executor once, which verifies it (action-envelope R34).
// It is never handed after any manifest is accepted, and never on a later
// STATUS. The reply reaches the control plane through the relay like every
// INSTALL_* reply (R34). A missing, unsafe, oversize or empty file is
// logged and not sent: envelopes stay refused (MANIFEST_REQUIRED) until the
// control plane delivers a manifest (agent-identity R18). It reports
// whether a reply that is not a refusal came back.
func handBundleManifest(ctx context.Context, start ipc.Reply, ex ManifestInstaller, read func(string, int64) ([]byte, error), log *slog.Logger) bool {
	if start.Type == ipc.ReplyRefusal || ctx.Err() != nil {
		return false
	}
	body, ok := start.UnsignedBody, true
	if start.Signed != nil {
		body, ok = advisory.SignedBody(start.Signed)
	}
	if !ok {
		return false
	}
	if h, ok := advisory.DecodeStatus(body); !ok || !h.ManifestNoneAccepted {
		return false
	}
	doc, err := read(bundleManifestPath, ipc.MaxManifestBytes)
	if err == nil && len(doc) == 0 {
		log.Warn("agent: bundle manifest is empty; not handed to the executor")
		return false
	}
	if err != nil {
		log.Warn("agent: bundle manifest unreadable; not handed to the executor", "error", err.Error())
		return false
	}
	rep, err := ex.InstallManifest(ctx, doc)
	switch {
	case err != nil:
		log.Warn("agent: bundle manifest handoff not delivered", "error", err.Error())
		return false
	case rep.Type == ipc.ReplyRefusal:
		log.Warn("agent: bundle manifest handoff refused", "refusal", rep.Refusal.String())
		return false
	}
	log.Info("agent: bundle manifest handed to the executor")
	return true
}

// firstReply keeps the first STATUS reply the monitor delivers: the one to
// the STATUS sent at start, the only one R33 acts on.
type firstReply struct {
	mu sync.Mutex
	r  *ipc.Reply
}

func (f *firstReply) on(r ipc.Reply) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.r == nil {
		f.r = &r
	}
}

func (f *firstReply) get() *ipc.Reply {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.r
}

// startAndHand sends the STATUS at start (executor-ipc R47) and applies
// R33 to its reply only. It runs before any control-plane connection, so
// the handoff cannot race a manifest the control plane delivers; it is
// bounded by one INSTALL_MANIFEST round trip (ipc.TrustReplyTimeout). If
// the start STATUS fails, nothing is handed in this run: the control plane
// delivers the manifest after enrollment (agent-identity R18).
func startAndHand(ctx context.Context, start func(context.Context) bool, first *firstReply, ex ManifestInstaller,
	read func(string, int64) ([]byte, error), log *slog.Logger) {
	if !start(ctx) {
		log.Warn("agent: executor unavailable at start")
		return
	}
	if r := first.get(); r != nil {
		handBundleManifest(ctx, *r, ex, read, log)
	}
}
