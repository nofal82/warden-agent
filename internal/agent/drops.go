package agent

import (
	"slices"

	agentapiv1 "github.com/nofal82/warden-agent/api/proto/warden/agentapi/v1"
)

// maxDropCount is the RedactDropCount.dropped limit (2^40, agent-api §4.4).
const maxDropCount = uint64(1) << 40

// HealthDrops is HealthReport field 10 (redaction §4.6a, R41a) over every
// redaction source of the agent: the log pipeline, the typed-result
// pipeline and the relay's withheld unsigned bodies. Counts of one class
// from several sources are added (saturating at 2^40); a nil source,
// a class outside the wire enum and a class with no drops are left out;
// the result is sorted by class.
func HealthDrops(sources ...func() []*agentapiv1.RedactDropCount) func() []*agentapiv1.RedactDropCount {
	return func() []*agentapiv1.RedactDropCount {
		per := map[agentapiv1.RedactClass]uint64{}
		for _, src := range sources {
			if src == nil {
				continue
			}
			for _, d := range src() {
				c := d.GetClass()
				if c < agentapiv1.RedactClass_REDACT_CLASS_T_NAME || c > agentapiv1.RedactClass_REDACT_CLASS_UNSIGNED_BODY {
					continue
				}
				per[c] = min(per[c]+min(d.GetDropped(), maxDropCount), maxDropCount)
			}
		}
		out := make([]*agentapiv1.RedactDropCount, 0, len(per))
		for c, n := range per {
			if n > 0 {
				out = append(out, &agentapiv1.RedactDropCount{Class: c, Dropped: n})
			}
		}
		slices.SortFunc(out, func(a, b *agentapiv1.RedactDropCount) int { return int(a.GetClass()) - int(b.GetClass()) })
		return out
	}
}

// Drops is the relay's part of HealthReport field 10: every unsigned body
// withheld since start (match, error or rules unavailable), as class
// UNSIGNED_BODY (redaction §4.6a, R18).
func (r *Relay) Drops() []*agentapiv1.RedactDropCount {
	c := r.Counts()
	n := c.Withheld + c.WithheldError + c.RulesUnavailable
	if n == 0 {
		return nil
	}
	return []*agentapiv1.RedactDropCount{{Class: agentapiv1.RedactClass_REDACT_CLASS_UNSIGNED_BODY, Dropped: min(n, maxDropCount)}}
}
