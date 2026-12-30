package agent

import (
	"bytes"
	"context"
	"log/slog"
	"time"

	"github.com/nofal82/warden-agent/internal/ipc"
)

// HandBundleManifest is handBundleManifest, the R33 bundle-manifest
// handoff at agent start (issue #109). Since issue #133 it also returns
// the document still to be sent when the handoff got no answer.
var HandBundleManifest = handBundleManifest

// StartAndHand runs the start STATUS and the R33 handoff with a fresh
// first-reply holder; onReply is what the monitor would be given, pending
// what startAndHand leaves to send again (issue #133).
func StartAndHand(ctx context.Context, start func(context.Context, func(ipc.Reply)) bool, ex ManifestInstaller,
	read func(string, int64) ([]byte, error), log *slog.Logger) (onReply func(ipc.Reply), pending []byte) {
	first := &firstReply{}
	pending = startAndHand(ctx, func(ctx context.Context) bool { return start(ctx, first.on) }, first, ex, read, log)
	return first.on, pending
}

// PendBundle is pendBundle: the bundle manifest left unanswered at start
// becomes pending unless a control-plane manifest already is (issue #133).
func (d *Dispatcher) PendBundle(doc []byte) { d.pendBundle(doc) }

// SetSleep replaces the R47 backoff sleep of runTrust. Call it before Run.
func (d *Dispatcher) SetSleep(f func(ctx context.Context, dur time.Duration) error) { d.sleep = f }

// PendingManifest is a copy of the pending manifest, nil when none is.
func (d *Dispatcher) PendingManifest() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.manifest == nil {
		return nil
	}
	return bytes.Clone(d.manifest)
}
