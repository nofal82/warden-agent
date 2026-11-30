package ipcserver

import "time"

// Options are the fixed parameters of the two sockets. Every field is
// unexported: the shipped binary can only build them with NewOptions. Tests
// change the root identity, timeouts and clock with ForTest, which exists
// only under the wardentest build tag (testoptions.go).
type Options struct {
	agentUID, socketGID    uint32
	agentEnabled           bool
	rootUID, rootGID       uint32
	header, payload, write time.Duration
	maxAgent, maxRoot      int
	now                    func() time.Time
}

// NewOptions gives the production values of executor-ipc §7 and R1. When
// agentEnabled is false (executor.conf invalid, agent-packaging R16) only
// the root socket is bound.
func NewOptions(agentUID, socketGID uint32, agentEnabled bool) Options {
	return Options{
		agentUID: agentUID, socketGID: socketGID, agentEnabled: agentEnabled,
		rootUID: 0, rootGID: 0,
		header: 5 * time.Second, payload: 10 * time.Second, write: 10 * time.Second,
		maxAgent: 6, maxRoot: 2,
		now: time.Now,
	}
}
