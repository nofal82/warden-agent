package agent_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"testing"

	"github.com/nofal82/warden-agent/internal/agent"
	"github.com/nofal82/warden-agent/internal/identity"
)

// TestServeExecutorStatusFirst: executor-ipc R47, the STATUS at start is
// sent before any connection to the control plane, with the binding key
// for R5a, and health reports what the Monitor reports (R46).
func TestServeExecutorStatusFirst(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		loadErr error
		wantKey bool
		called  bool
	}{
		{name: "binding present", wantKey: true, called: true},
		{name: "binding absent", loadErr: fmt.Errorf("read: %w", fs.ErrNotExist), called: true},
		{name: "binding invalid", loadErr: errors.New("executor-binding: wrong size")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, deps := newFixture(t, withToken())
			deps.Enroll = func(context.Context, *identity.StateDir, identity.EnrollInput, identity.EnrollFunc) (identity.Identity, error) {
				f.rec.add("Enroll")
				return enrolledIdentity(t), nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := withServe(f, &deps, cancel, 1)
			if tc.loadErr != nil {
				// Only the read at start fails; enrollment reads it again.
				first, load := true, deps.LoadBinding
				deps.LoadBinding = func() (identity.ExecutorBinding, error) {
					if first {
						first = false
						return identity.ExecutorBinding{}, tc.loadErr
					}
					return load()
				}
			}
			var gotKey []byte
			var full func() bool
			deps.Executor = func(_ context.Context, key []byte, outboxFull func() bool, _ *slog.Logger) agent.ExecutorLink {
				f.rec.add("Executor")
				gotKey, full = key, outboxFull
				return agent.ExecutorLink{Available: func() bool { return true }}
			}
			if err := agent.Serve(ctx, deps); err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("Serve = %v", err)
			}
			calls := f.rec.got()
			if got := slices.Contains(calls, "Executor"); got != tc.called {
				t.Fatalf("Executor called = %v, want %v (calls %v)", got, tc.called, calls)
			}
			if !tc.called {
				if s.cfg.ExecutorAvailable() {
					t.Error("executor reported available with an unusable binding file")
				}
				return
			}
			if slices.Index(calls, "Executor") > slices.Index(calls, "CheckRules") {
				t.Errorf("calls = %v, want the STATUS at start first", calls)
			}
			if tc.wantKey != (gotKey != nil) || tc.wantKey && !slices.Equal(gotKey, f.binding.PublicKey[:]) {
				t.Errorf("binding key = %x", gotKey)
			}
			if !s.cfg.ExecutorAvailable() {
				t.Error("ExecutorAvailable does not come from the Executor step")
			}
			if full == nil || full() {
				t.Error("outboxFull reports full for an empty outbox")
			}
			// R21: without a relay and an outbox that can be written, no
			// delivery is taken, so none is acknowledged.
			if s.cfg.Deliver != nil {
				t.Error("Deliver set without an executor client and an outbox writer")
			}
		})
	}
}
