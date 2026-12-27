package planfile

import (
	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/firemon/access"
)

// Selection identifies the source of a reviewed member and its order context.
// Use Binding for inventory-backed deployments, Source for standalone observations.
type Selection struct {
	Binding *Binding
	Source  Source
	Segment *PartialOrder
}

// Segment identifies a member script exported from an order still under review.
type Segment struct {
	Cluster string       `json:"cluster"`
	Rows    []SegmentRow `json:"tickets"`
}

// SegmentRow refers to the original input line, including unchanged dependencies.
// Verified is restricted to this member. Pending describes the remaining order.
type SegmentRow struct {
	Line         int                `json:"line"`
	Ticket       string             `json:"ticket,omitempty"`
	Request      evidence.Digest    `json:"request_digest"`
	Dependencies []int              `json:"depends_on_lines,omitempty"`
	FirstStep    int                `json:"first_step,omitempty"`
	StepCount    int                `json:"step_count,omitempty"`
	Verified     []access.Scope     `json:"verified,omitempty"`
	Pending      []access.Scope     `json:"pending,omitempty"`
	Issue        access.ReviewIssue `json:"review_issue,omitzero"`
}

func (s *Segment) valid(steps int) bool {
	position := 0
	changed, pending := false, false
	lines := make(map[int]bool)
	for _, row := range s.Rows {
		if row.Line <= 0 || lines[row.Line] || !row.Request.Valid() {
			return false
		}
		for _, dep := range row.Dependencies {
			if !lines[dep] || dep >= row.Line {
				return false
			}
		}
		if row.StepCount < 0 || row.StepCount > steps-position || row.StepCount == 0 && (row.FirstStep != 0 || len(row.Verified) > 0) || row.StepCount > 0 && row.FirstStep != position+1 {
			return false
		}
		position += row.StepCount
		for _, scope := range row.Verified {
			if scope.Src == "" || scope.Dst == "" || scope.Service == "" || scope.Code != "" {
				return false
			}
		}
		changed = changed || len(row.Verified) > 0
		pending = pending || len(row.Pending) > 0 || row.Issue.Code != ""
		lines[row.Line] = true
	}
	return s.Cluster != "" && changed && pending && position == steps
}

// ScopeDigest is empty for whole approvals. A distinct domain binds the
// confirmation to the entire envelope, including target, steps and open rows.
func (d *Document) ScopeDigest() evidence.Digest {
	if d == nil || d.recipe == nil || d.recipe.Segment == nil {
		return ""
	}
	return evidence.DigestOf([]byte("firemon.segment.v1\x00" + string(d.digest)))
}

// Segment returns the verified and outstanding ranges as a detached copy.
func (d *Document) Segment() *Segment {
	if d == nil || d.recipe == nil || d.recipe.Segment == nil {
		return nil
	}
	// Change decodes an independent copy from the checked envelope.
	r, ok := d.plan.Change().(*recipe)
	if !ok {
		return nil
	}
	return r.Segment
}
