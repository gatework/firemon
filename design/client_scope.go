package design

import (
	"cmp"
	"context"
	"fmt"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// A post-DNAT selector can match direct connections and several public
// endpoints. The inverse image is only a candidate: replay through the
// actual rule order to discard shadowed mappings and exemptions.
func originalCandidates(ctx context.Context, fw *firemon.Firewall, policy traffic.Space, approved traffic.Region) (traffic.Region, error) {
	candidates := traffic.NewRegion(policy).SubtractRegion(approved)
	add := func(s traffic.Space) {
		if !s.IsEmpty() && s.Src.SharesFamily(s.Dst) {
			candidates = candidates.Union(traffic.NewRegion(s).SubtractRegion(approved))
		}
	}
	for _, m := range fw.StaticMappings() {
		if m.Spec().Disabled {
			continue
		}
		backend, mapped := m.MatchBounds()
		if !backend.Overlaps(policy.Dst) {
			continue
		}
		if !query.TakeWork(ctx, 1+candidates.Len()) {
			return traffic.Region{}, ErrUnverifiable
		}
		if m.Decidable() {
			mapped = m.ToMapped(policy.Dst)
		}
		add(traffic.Space{Src: policy.Src, Dst: mapped, Service: policy.Service})
	}
	for _, n := range fw.NATRulesFor(firemon.NATKindDestination) {
		if n.Spec().Disabled || n.Exempts() {
			continue
		}
		if !query.TakeWork(ctx, 1+candidates.Len()) {
			return traffic.Region{}, ErrUnverifiable
		}
		add(originalDestination(n, policy))
	}
	return candidates, ctx.Err()
}

func originalDestination(n *firemon.NATRule, policy traffic.Space) traffic.Space {
	before := n.Bound()
	before.Src = before.Src.Intersect(policy.Src)
	if !n.Decidable() {
		return before
	}
	after := before
	if dst := n.Translated(firemon.NATKindDestination); !dst.IsEmpty() {
		after.Dst = dst
	}
	if port := n.Translation(firemon.NATKindDestination).Port; port != 0 {
		after.Service = before.Service.WithDestinationPort(port)
	}
	original := (query.Translation{Original: before, Translated: after}).Before(policy)
	if m := n.OffsetMapping(firemon.NATKindDestination); m != nil && !original.IsEmpty() {
		original.Dst = m.ToMapped(policy.Dst).Intersect(before.Dst)
	}
	return original
}

// checkClientScope is shared by candidate verification and final readback.
// TrafficToPermit contains only policy packets whose old decision did not
// establish access throughout the intent window. A second original tuple
// reaching the same packet on this zone pair would gain that access too.
func checkClientScope(ctx context.Context, fw *firemon.Firewall, needs []accessGap, at time.Time, parts []planPart) error {
	if fw.Semantics().PolicyDestination == firemon.AddressStageOriginal || len(needs) == 0 {
		return nil
	}
	ctx = query.WithWorkBudget(ctx, 0)
	var engine *query.Engine
	for _, n := range needs {
		for _, s := range n.trafficToPermit.Spaces() {
			aliases, err := originalCandidates(ctx, fw, s, n.original)
			if err != nil {
				return err
			}
			if aliases.IsEmpty() {
				continue
			}
			if engine == nil {
				engine = query.New(fw, query.Options{})
			}
			if err := checkAliases(ctx, engine, n, s, aliases, at, parts); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkAliases(ctx context.Context, engine *query.Engine, n accessGap, s traffic.Space, aliases traffic.Region, at time.Time, parts []planPart) error {
	for _, candidate := range aliases.Spaces() {
		req := query.Request{Src: candidate.Src, Dst: candidate.Dst, Service: candidate.Service, At: at, Strict: true}
		err := visitClientPaths(ctx, engine, req, n.from, func(path *query.Path) error {
			if path.To != n.to || !path.Policy.Overlaps(s) {
				return nil
			}
			client := path.OriginalPart(s)
			for _, part := range parts {
				if part.approvesPublication(engine.Firewall(), path, client) {
					return nil
				}
			}
			return fmt.Errorf("%w: %s also reaches %s on %s -> %s", ErrOutsideIntent, client, s, n.from, n.to)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// A later step may explicitly publish an endpoint opened earlier in the
// same batch. Only its newly added mapping and exact reviewed client tuples
// qualify. The complete translation and its own scope are rechecked separately.
func (part planPart) approvesPublication(fw *firemon.Firewall, path *query.Path, client traffic.Space) bool {
	hit := path.DestinationNAT
	if hit == nil || !part.verified || part.addedNAT == "" || part.nat == nil {
		return false
	}
	switch part.nat.Mode {
	case NATModeDestination:
		if hit.Rule == nil || hit.Rule.Spec().ID != part.addedNAT {
			return false
		}
	case NATModeStatic:
		if hit.Static == nil || hit.Static.Spec().ID != part.addedNAT {
			return false
		}
	case NATModeUnset, NATModeSource:
		return false
	}
	r := part.intent.Request(part.at)
	r.VirtualRouter = cmp.Or(r.VirtualRouter, fw.Semantics().DefaultVirtualRouter)
	n := natPlan{intent: part.intent, req: r}
	if !n.onRequestedPath(*path) {
		return false
	}
	service, err := publishedService(part.intent.Service, part.nat.Port)
	approved := traffic.Space{Src: r.Src, Dst: host(part.nat.Address), Service: service}
	return err == nil && approved.ContainsSpace(client)
}

// visitClientPaths evaluates all physical arrivals that can enter the
// changed rule. Use explicit zone pairs for bridged interfaces, whose
// egress cannot be discovered by routing.
func visitClientPaths(ctx context.Context, engine *query.Engine, req query.Request, from string, visit func(*query.Path) error) error {
	fw := engine.Firewall()
	seen := false
	for _, iface := range fw.Interfaces() {
		if iface.Management || iface.Zone == "" || from != "" && from != iface.Zone {
			continue
		}
		seen = true
		req.IngressInterface = iface.Name
		exits := []string{""}
		if z, _ := fw.Zone(iface.Zone); z.Mode == firemon.ZoneModeLayer2 {
			exits = zoneNames(fw)
		}
		for _, to := range exits {
			req.ToZone = to
			if err := visitArrival(ctx, engine, req, visit); err != nil {
				return err
			}
		}
	}
	if !seen {
		return fmt.Errorf("%w: no data-plane ingress for NAT scope", ErrUnverifiable)
	}
	return ctx.Err()
}

func visitArrival(ctx context.Context, engine *query.Engine, req query.Request, visit func(*query.Path) error) error {
	res, err := engine.QueryContext(ctx, req)
	if err != nil {
		return err
	}
	if res.Incomplete || len(res.UnknownZones) > 0 || len(res.ConfigurationGaps) > 0 || res.Unplaced || !res.Unrouted.IsEmpty() || len(res.Paths) == 0 {
		return fmt.Errorf("%w: incomplete NAT paths", ErrUnverifiable)
	}
	for i := range res.Paths {
		path := &res.Paths[i]
		if len(path.NATUncertain) > 0 || path.To == "" {
			return fmt.Errorf("%w: unresolved NAT path for %s", ErrUnverifiable, path.Original)
		}
		if err := visit(path); err != nil {
			return err
		}
	}
	return nil
}
