package planfile

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/gatework/netops/v2/evidence"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
)

// PartialOrder supplies original assessments in input order, before any plans
// are merged. Only the evaluated member's verified steps can enter its script.
type PartialOrder struct {
	Cluster string
	Rows    []OrderRow
}

// OrderRow binds source identity to an analyzer result, including unchanged
// or pending rows. Request is the digest of the original request.
type OrderRow struct {
	Line         int
	Ticket       string
	Request      evidence.Digest
	Dependencies []int
	Report       *access.Assessment
}

func (o *PartialOrder) bind(ctx context.Context, ip netip.Addr, baseline string, steps []design.Step) (*Segment, error) {
	reports := make([]*access.Assessment, len(o.Rows))
	for i, row := range o.Rows {
		reports[i] = row.Report
	}
	issues, err := access.ReviewBatchContext(ctx, reports)
	if err != nil {
		return nil, err
	}
	out := &Segment{Cluster: o.Cluster}
	position := 0
	for i, input := range o.Rows {
		r := input.Report
		if r == nil || issues[i].Code != "" {
			return nil, fmt.Errorf("%w: unresolved interaction at line %d", ErrReview, input.Line)
		}
		row := SegmentRow{Line: input.Line, Ticket: input.Ticket, Dependencies: input.Dependencies, Request: input.Request, Pending: r.PendingScopes, Issue: r.ReviewReason}
		for _, fw := range r.Firewalls {
			if fw.Cluster != o.Cluster || !access.VerifiedMemberPlan(fw.Plan) {
				continue
			}
			addr, err := netip.ParseAddr(access.Device(fw).Host)
			local := fw.Plan.Steps()
			if err != nil || addr.Unmap() != ip.Unmap() || fw.Plan.Baseline != baseline || row.StepCount != 0 ||
				len(local) == 0 || len(local) > len(steps)-position || !sameSteps(local, steps[position:position+len(local)]) {
				return nil, fmt.Errorf("%w: different member or steps at line %d", ErrReview, input.Line)
			}
			if fw.Plan.Ready() {
				row.Verified = fw.VerifiedScopes()
				if len(row.Verified) == 0 {
					return nil, fmt.Errorf("%w: missing verified scopes at line %d", ErrReview, input.Line)
				}
			}
			row.FirstStep, row.StepCount = position+1, len(local)
			position += len(local)
			baseline = fw.Plan.ExpectedFingerprint()
		}
		out.Rows = append(out.Rows, row)
	}
	if !out.valid(len(steps)) {
		return nil, fmt.Errorf("%w: incomplete step mapping", ErrReview)
	}
	return out, nil
}

// Compare the complete portable inputs in the same encoding the codec replays.
func sameSteps(a, b []design.Step) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && bytes.Equal(left, right)
}
