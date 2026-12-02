package executor

import (
	"fmt"
	"io"
	"log/slog"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
	"github.com/nofal82/warden-agent/internal/executor/resultkey"
	"github.com/nofal82/warden-agent/internal/executor/rootfile"
)

// Paths are the executor's fixed file locations (agent-packaging §4.3).
type Paths struct {
	Conf, Seed, SocketDir         string
	ServerID, RootKey, Keyset     string
	Catalog, Manifest, TrustState string
	TrustLock, ControlPlaneCA     string
	Store                         string
}

// DefaultPaths returns the production locations. It is a function over
// constants, not a variable, so no linked package can redirect them.
func DefaultPaths() Paths {
	return Paths{
		Conf:           "/etc/warden-executor/executor.conf",
		Seed:           "/etc/warden-executor/result-key.seed",
		SocketDir:      "/run/warden-executor",
		ServerID:       "/etc/warden-executor/server-id",
		RootKey:        "/etc/warden-executor/root-key.pub",
		Keyset:         "/etc/warden-executor/envelope-keys/keyset",
		Catalog:        "/etc/warden-executor/catalog",
		Manifest:       "/etc/warden-executor/manifest",
		TrustState:     "/var/lib/warden-executor/trust-state",
		TrustLock:      "/var/lib/warden-executor/trust-state.lock",
		ControlPlaneCA: "/etc/warden-agent/controlplane-ca.pem",
		Store:          "/var/lib/warden-executor/envelopes",
	}
}

// State is what the executor loaded at start. A nil Key or Conf means that
// part failed; Health names why, for the status reply.
type State struct {
	BootID [16]byte
	Key    *resultkey.Key
	Conf   *Config
	Health []wardenv1.HealthCondition
}

// Start draws the boot ID and loads the result key and executor.conf.
// Only a failure of the random source stops the start (R36a); a missing
// key or configuration is reported in health (R31, R16).
func Start(p rootfile.Policy, paths Paths, random io.Reader) (*State, error) {
	if random == nil {
		return nil, fmt.Errorf("draw boot_id: no random source")
	}
	s := &State{}
	if _, err := io.ReadFull(random, s.BootID[:]); err != nil {
		return nil, fmt.Errorf("draw boot_id: %w", err)
	}
	key, err := resultkey.Load(p, paths.Seed)
	if err != nil {
		slog.Error("result key unavailable; every EXECUTE is refused", "err", err)
		s.Health = append(s.Health, wardenv1.HealthCondition_HEALTH_CONDITION_RESULT_KEY_MISSING_OR_INVALID)
	} else {
		s.Key = key
	}
	conf, err := LoadConfig(p, paths.Conf)
	if err != nil {
		slog.Error("executor.conf invalid; serving the root socket only", "err", err)
		s.Health = append(s.Health, wardenv1.HealthCondition_HEALTH_CONDITION_AGENT_UID_INVALID)
	} else {
		s.Conf = &conf
	}
	return s, nil
}

// ExecuteAllowed is false while outcomes cannot be signed (R31).
func (s *State) ExecuteAllowed() bool { return s.Key != nil }

// AgentSocketAllowed is false without a valid agent uid (R16).
func (s *State) AgentSocketAllowed() bool { return s.Conf != nil }
