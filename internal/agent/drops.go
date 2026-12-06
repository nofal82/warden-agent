package agent

import (
	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
)

// HealthDrops is HealthReport field 10 (redaction §4.6a, R41a) over every
// redaction source of the agent: the log pipeline, the typed-result
// pipeline and the relay's withheld unsigned bodies. Counts of one class
// from several sources are added; a nil source is skipped.
func HealthDrops(sources ...func() []*agentapiv1.RedactDropCount) func() []*agentapiv1.RedactDropCount {
	return func() []*agentapiv1.RedactDropCount { return nil } // stub (#101)
}

// Drops is the relay's part of HealthReport field 10: every unsigned body
// withheld since start (match, error or rules unavailable), as class
// UNSIGNED_BODY (redaction §4.6a, R18).
func (r *Relay) Drops() []*agentapiv1.RedactDropCount {
	return nil // stub (#101)
}
