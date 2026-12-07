package migrate

import (
	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

// Result is a translation.
type Result struct {
	// Config is the target configuration the plan builds.
	Config *firemon.Config `json:"-"`
	// Plan creates Config on an empty target device; it is rendered, not
	// deployed.
	Plan  *design.Plan `json:"plan"`
	Items []Item       `json:"items"`
	// Script is the rendered artifact used for target readback.
	Script design.Script `json:"script"`
	// ReadbackFingerprint identifies the configuration parsed from Script.
	ReadbackFingerprint string `json:"readback_fingerprint,omitempty"`
	// ReadbackIssue explains why target command readback was unavailable
	// or incomplete. Exact fidelity requires a successful readback.
	ReadbackIssue string `json:"readback_issue,omitempty"`
	// DisabledDenies are the source deny rules carried over disabled: the
	// traffic they blocked is not blocked by them on the target, and the
	// migration is not safe to apply until they are fixed.
	DisabledDenies []string `json:"disabled_denies,omitempty"`
	// DisabledNATs lists active source translations the target omits or keeps disabled.
	DisabledNATs []string `json:"disabled_nats,omitempty"`
	// ReviewIssues explains which fidelity differences affect cutover.
	ReviewIssues []ReviewIssue `json:"review_issues,omitempty"`
}

// NeedsReview reports whether the generated commands require operator intervention before cutover.
func (r Result) NeedsReview() bool {
	return len(r.ReviewIssues) != 0 || len(r.DisabledDenies) != 0 || len(r.DisabledNATs) != 0 || r.ReadbackIssue != ""
}

// Count returns the number of items of a fidelity.
func (r Result) Count(f Fidelity) int {
	n := 0
	for _, it := range r.Items {
		if it.Fidelity == f {
			n++
		}
	}
	return n
}
