package design

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// A deny expressed only in the client tuple is insufficient on devices
// that check policy after destination translation. Trace each potential
// publication and any direct paths through NAT, routing and policy.
// Only a policy tuple in the approved block can be denied by a global rule.
func translatedBlocks(ctx context.Context, e *query.Engine, s traffic.Space, intent Intent, at time.Time) (bool, []string, error) {
	req := query.Request{Src: s.Src, Dst: s.Dst, Service: s.Service, Applications: intent.Applications, Strict: true, At: at}
	var ids []string
	var open bool
	err := visitClientPaths(ctx, e, req, "", func(path *query.Path) error {
		for _, d := range path.Decisions {
			if d.Outcome != query.OutcomeDeny {
				if !s.ContainsSpace(d.Space.Bounds()) {
					return fmt.Errorf("%w: %s reaches %s after destination NAT", ErrNotBlocked, path.Original, path.Policy)
				}
				open = true
				continue
			}
			if !slices.Contains(ids, d.Rule.ID()) {
				ids = append(ids, d.Rule.ID())
			}
		}
		return nil
	})
	return open, ids, err
}

func mayTranslateDestination(fw *firemon.Firewall, s traffic.Space) bool {
	if fw.Semantics().PolicyDestination == firemon.AddressStageOriginal {
		return false
	}
	for _, m := range fw.StaticMappings() {
		_, mapped := m.MatchBounds()
		if !m.Spec().Disabled && mapped.Overlaps(s.Dst) {
			return true
		}
	}
	for _, n := range fw.NATRulesFor(firemon.NATKindDestination) {
		if !n.Spec().Disabled && !n.Exempts() && n.Bound().Overlaps(s) {
			return true
		}
	}
	return false
}

// A global deny on a private server must not break service through an
// unrequested VIP. Check the original disposition at every policy change
// in the block window, including permits that are currently inactive.
func checkBlockAliases(ctx context.Context, fw *firemon.Firewall, s traffic.Space, intent Intent, at time.Time) error {
	if fw.Semantics().PolicyDestination == firemon.AddressStageOriginal {
		return nil
	}
	ctx = query.WithWorkBudget(ctx, 0)
	aliases, err := originalCandidates(ctx, fw, s, traffic.NewRegion(s))
	if err != nil || aliases.IsEmpty() {
		return err
	}
	timed := slices.DeleteFunc(fw.Rules(), func(r *firemon.SecurityRule) bool {
		return r.Ignored() || !r.Scheduled() || !r.Bound().Overlaps(s)
	})
	times, err := fw.PolicyTimes(at, intent.Schedule, timed)
	if err != nil {
		return err
	}
	engine := query.New(fw, query.Options{})
	for _, instant := range times {
		for _, a := range aliases.Spaces() {
			request := query.Request{Src: a.Src, Dst: a.Dst, Service: a.Service, At: instant, Strict: true, Applications: intent.Applications}
			if err := visitClientPaths(ctx, engine, request, "", func(path *query.Path) error {
				if path.Region(query.OutcomePermit).Overlaps(s) || path.Region(query.OutcomeUnknown).Overlaps(s) {
					return fmt.Errorf("%w: deny would also affect %s", ErrOutsideIntent, path.OriginalPart(s))
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
	return nil
}
