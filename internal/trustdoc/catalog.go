package trustdoc

import (
	"crypto/sha256"
	"crypto/subtle"
	"math"
	"regexp"
	"strings"

	wardenv1 "github.com/nofal82/warden-agent/api/proto/warden/v1"
)

// Limits of §4.5.
const (
	maxCatalogEntries   = 64
	maxSteps            = 32
	maxStepPrimitives   = 8
	maxUnitCategories   = 3
	maxRenewalUnits     = 4
	maxVersionLen       = 32
	defaultMaxActPerHr  = 3 // action-envelope R40: absent means 3
	maxActStepsPerHour  = 60
	renewalPlaybookID   = "tls-cert-expiring" // the only entry with renewal units (R24, P14)
	catalogDigestLength = sha256.Size
)

var (
	// Step id (action-envelope §4.2).
	stepIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	// SemVer 2.0.0 without build metadata, as the contract's pattern.
	semverRE = regexp.MustCompile(`^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$`)
)

// fixedRollbackKind is the executor's fixed table of typed-action-catalog
// §4.4: each primitive's rollback kind. Read primitives (P1–P10) are
// NOT_APPLICABLE and no act primitive is, so "one rollback kind per step"
// also means "one class per step" (R24). P20 was removed and has no entry.
var fixedRollbackKind = map[wardenv1.Primitive]wardenv1.RollbackKind{
	1: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE, 2: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE,
	3: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE, 4: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE,
	5: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE, 6: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE,
	7: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE, 8: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE,
	9: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE, 10: wardenv1.RollbackKind_ROLLBACK_KIND_NOT_APPLICABLE,
	11: wardenv1.RollbackKind_ROLLBACK_KIND_NONE_NEEDED, 12: wardenv1.RollbackKind_ROLLBACK_KIND_NONE_NEEDED,
	13: wardenv1.RollbackKind_ROLLBACK_KIND_NONE_NEEDED, 14: wardenv1.RollbackKind_ROLLBACK_KIND_NONE_NEEDED,
	15: wardenv1.RollbackKind_ROLLBACK_KIND_INVERSE,
	16: wardenv1.RollbackKind_ROLLBACK_KIND_IMPOSSIBLE,
	17: wardenv1.RollbackKind_ROLLBACK_KIND_HOUSEKEEPING, 18: wardenv1.RollbackKind_ROLLBACK_KIND_HOUSEKEEPING,
	19: wardenv1.RollbackKind_ROLLBACK_KIND_HOUSEKEEPING,
	21: wardenv1.RollbackKind_ROLLBACK_KIND_NONE_NEEDED,
	22: wardenv1.RollbackKind_ROLLBACK_KIND_IMPOSSIBLE,
}

// VerifiedCatalog is a playbook catalog that passed VerifyCatalog. Body is
// the verifier's own decoded copy; callers treat it as read-only, as with
// Manifest; the executor keeps its own verified copy and nothing outside
// this package mutates it. It satisfies Catalog, so a manifest can be checked against it.
type VerifiedCatalog struct {
	Body *wardenv1.CatalogBody
	// KeyID is the fingerprint of the release key that signed it.
	KeyID [sha256.Size]byte
	// Hash is the R7 document hash, SHA-256(DOMAIN || 0x00 || body).
	Hash [sha256.Size]byte
}

// Sequence is the catalog's sequence number. Whether it is acceptable is
// for the executor's trust state to decide (action-envelope R33, D4).
func (c *VerifiedCatalog) Sequence() uint64 { return c.Body.GetSequence() }

// MaxActStepsPerHour returns the entry's effective limit (3 when absent)
// and false when the catalog has no entry for the playbook.
func (c *VerifiedCatalog) MaxActStepsPerHour(playbookID string) (uint32, bool) {
	for _, e := range c.Body.GetEntries() {
		if e.GetPlaybookId() == playbookID {
			if e.MaxActStepsPerHour == nil {
				return defaultMaxActPerHr, true
			}
			return e.GetMaxActStepsPerHour(), true
		}
	}
	return 0, false
}

// VerifyCatalog verifies raw as a playbook catalog signed by one of the
// release keys of ks, the installed verified keyset (R15; there is no
// separate release-key file). A nil ks is trust state unavailable. Every
// failure is a *Rejection with CodeCatalogInvalid (action-envelope D3).
func VerifyCatalog(raw []byte, ks *Keyset) (*VerifiedCatalog, error) {
	c, reason := verifyCatalog(raw, ks)
	if reason != "" {
		return nil, reject(CodeCatalogInvalid, reason)
	}
	return c, nil
}

func verifyCatalog(raw []byte, ks *Keyset) (*VerifiedCatalog, string) {
	if ks == nil {
		return nil, "trust state unavailable"
	}
	doc, reason := openOuterSig(raw, MaxCatalogBytes, minECDSASig, maxECDSASig, "signature is not 8 to 72 bytes")
	if reason != "" {
		return nil, reason
	}
	key, ok := releaseKeyFor(ks, doc.GetKeyId())
	if !ok {
		return nil, "key_id is not a release key of the installed keyset"
	}
	body := new(wardenv1.CatalogBody)
	hash, reason := verifyThenDecode(DomainCatalog, doc, body, func(msg, sig []byte) bool {
		return verifyP256(key.pub, msg, sig)
	})
	if reason != "" {
		return nil, reason
	}
	if reason := checkCatalogBody(body); reason != "" {
		return nil, reason
	}
	return &VerifiedCatalog{Body: body, KeyID: key.id, Hash: hash}, ""
}

// releaseKeyFor finds the release key whose fingerprint is id (R10).
func releaseKeyFor(ks *Keyset, id []byte) (releaseKey, bool) {
	for _, k := range ks.release {
		if subtle.ConstantTimeCompare(k.id[:], id) == 1 {
			return k, true
		}
	}
	return releaseKey{}, false
}

func checkCatalogBody(b *wardenv1.CatalogBody) string {
	switch {
	case b.GetFormatVersion() != 1:
		return "unsupported format_version"
	case b.GetSequence() < 1 || b.GetSequence() > math.MaxInt64:
		return "sequence out of range"
	case b.GetPublishedAt() < 1 || b.GetPublishedAt() > maxTime:
		return "published_at out of range"
	case len(b.GetEntries()) > maxCatalogEntries:
		return "too many entries"
	}
	entries := b.GetEntries()
	for i, e := range entries {
		if i > 0 && entries[i-1].GetPlaybookId() >= e.GetPlaybookId() {
			return "entries not sorted or not distinct"
		}
		if r := checkEntry(e); r != "" {
			return r
		}
	}
	return ""
}

func checkEntry(e *wardenv1.CatalogEntry) string {
	switch {
	case !playbookIDRE.MatchString(e.GetPlaybookId()):
		return "malformed playbook_id"
	case len(e.GetVersion()) > maxVersionLen || !semverRE.MatchString(e.GetVersion()):
		return "malformed version"
	case len(e.GetDigest()) != catalogDigestLength:
		return "digest is not 32 bytes"
	case e.GetMaxRisk() < wardenv1.Risk_RISK_LOW || e.GetMaxRisk() > wardenv1.Risk_RISK_HIGH:
		return "invalid max_risk"
	case e.GetAutonomyCeiling() < wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L0 || e.GetAutonomyCeiling() > wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L3:
		return "invalid autonomy_ceiling"
	case e.MaxActStepsPerHour != nil && (e.GetMaxActStepsPerHour() < 1 || e.GetMaxActStepsPerHour() > maxActStepsPerHour):
		return "max_act_steps_per_hour out of range"
	}
	impossible, r := checkSteps(e.GetSteps())
	if r != "" {
		return r
	}
	if impossible && e.GetAutonomyCeiling() == wardenv1.AutonomyLevel_AUTONOMY_LEVEL_L3 {
		return "IMPOSSIBLE step with autonomy ceiling L3"
	}
	if !unitCategories(e.GetUnitCategories()) {
		return "malformed unit_categories"
	}
	if len(e.GetRenewalUnits()) > 0 && e.GetPlaybookId() != renewalPlaybookID {
		return "renewal_units on an entry other than tls-cert-expiring"
	}
	if !renewalUnits(e.GetRenewalUnits()) {
		return "malformed renewal_units"
	}
	return ""
}

// checkSteps applies the CatalogStep limits and R24; impossible reports
// whether any step's rollback kind is IMPOSSIBLE.
func checkSteps(steps []*wardenv1.CatalogStep) (impossible bool, reason string) {
	if len(steps) < 1 || len(steps) > maxSteps {
		return false, "steps count out of range"
	}
	for i, s := range steps {
		if !stepIDRE.MatchString(s.GetStepId()) || (i > 0 && steps[i-1].GetStepId() >= s.GetStepId()) {
			return false, "step_id malformed, unsorted or duplicated"
		}
		ps := s.GetAllowedPrimitives()
		if len(ps) < 1 || len(ps) > maxStepPrimitives {
			return false, "allowed_primitives count out of range"
		}
		for j, p := range ps {
			kind, known := fixedRollbackKind[p]
			switch {
			case !known:
				return false, "unknown or removed primitive"
			case j > 0 && ps[j-1] >= p:
				return false, "allowed_primitives not sorted or not distinct"
			case kind != s.GetRollbackKind():
				return false, "rollback_kind differs from the primitive's fixed kind"
			}
		}
		impossible = impossible || s.GetRollbackKind() == wardenv1.RollbackKind_ROLLBACK_KIND_IMPOSSIBLE
	}
	return impossible, ""
}

// unitCategories: 0 … 3 known values, sorted and distinct, ALL only alone
// (typed-action-catalog R6a).
func unitCategories(cs []wardenv1.UnitCategory) bool {
	if len(cs) > maxUnitCategories {
		return false
	}
	for i, c := range cs {
		if c < wardenv1.UnitCategory_UNIT_CATEGORY_WEB || c > wardenv1.UnitCategory_UNIT_CATEGORY_ALL ||
			(i > 0 && cs[i-1] >= c) {
			return false
		}
		if c == wardenv1.UnitCategory_UNIT_CATEGORY_ALL && len(cs) != 1 {
			return false
		}
	}
	return true
}

// renewalUnits: 0 … 4 concrete names of the typed-action-catalog §4.2
// service unit pattern (which also forbids `..`), sorted and distinct. A
// template name such as name@.service is refused (Nofal, 2026-11-30, #86).
func renewalUnits(units []string) bool {
	if len(units) > maxRenewalUnits || !sortedStrings(units) {
		return false
	}
	for _, u := range units {
		if !serviceUnitRE.MatchString(u) || strings.Contains(u, "..") || strings.HasSuffix(u, "@.service") {
			return false
		}
	}
	return true
}
