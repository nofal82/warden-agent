package agent

import (
	"context"
	"log/slog"

	"github.com/nofal82/warden-agent/internal/ipc"
)

// HandBundleManifest is handBundleManifest, the R33 bundle-manifest
// handoff at agent start (issue #109).
var HandBundleManifest = handBundleManifest

// StartAndHand runs the start STATUS and the R33 handoff with a fresh
// first-reply holder; onReply is what the monitor would be given.
func StartAndHand(ctx context.Context, start func(context.Context, func(ipc.Reply)) bool, ex ManifestInstaller,
	read func(string, int64) ([]byte, error), log *slog.Logger) (onReply func(ipc.Reply)) {
	first := &firstReply{}
	startAndHand(ctx, func(ctx context.Context) bool { return start(ctx, first.on) }, first, ex, read, log)
	return first.on
}
