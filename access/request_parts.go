package access

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Search partitions only at observed policy and forwarding boundaries.
// This caps independent proofs on a wide request without enumerating its IP pairs.
const maxScopeProofs = 128

type requestPart struct {
	request             query.Request
	space               traffic.Space
	issue               ReviewIssue
	currentUnknown      bool
	excludeSameEndpoint bool
	trace               inventory.Trace
	plans               []inventory.ClusterPlan
}

func (s requestPart) display() Scope {
	r := s.request
	scope := Scope{Src: s.space.Src.String(), Dst: s.space.Dst.String(), Service: s.space.Service.String(), ReviewIssue: s.issue,
		FromZone: r.FromZone, ToZone: r.ToZone, VirtualRouter: r.VirtualRouter, IngressInterface: r.IngressInterface, ExcludeSameEndpoint: s.excludeSameEndpoint, Users: r.Users, URLCategories: r.URLCategories, Applications: r.Applications}
	if len(r.DstDomains) == 1 {
		scope.Domain = r.DstDomains[0]
		if r.DomainAddresses(scope.Domain).IsEmpty() {
			scope.Dst = scope.Domain
		}
	}
	return scope
}

func requestSlices(req query.Request, tr inventory.Trace, in intake.Request) []requestPart {
	self := sameHosts(in, req.Service)
	var out []requestPart
	if !req.Dst.IsEmpty() {
		out = append(out, targetSlices(req, tr, "", req.Dst, self)...)
	}
	for _, d := range tr.Domains {
		dst := d.Addresses
		if dst.IsEmpty() {
			dst = traffic.AnyAddress()
		}
		out = append(out, targetSlices(req, tr, d.Name, dst, nil)...)
	}
	// Preserve the operator's source-major order when assigning new rule IDs.
	index := func(items []traffic.AddressSet, addresses traffic.AddressSet) int {
		return slices.IndexFunc(items, addresses.Overlaps)
	}
	slices.SortStableFunc(out, func(a, b requestPart) int {
		return cmp.Or(cmp.Compare(index(in.SrcItems, a.space.Src), index(in.SrcItems, b.space.Src)), cmp.Compare(index(in.DstItems, a.space.Dst), index(in.DstItems, b.space.Dst)))
	})
	return out
}

func sameHosts(in intake.Request, svc traffic.ServiceSet) []traffic.Space {
	sources := map[netip.Addr]bool{}
	for _, s := range in.SrcItems {
		if ip, ok := s.Single(); ok {
			sources[ip] = true
		}
	}
	var out []traffic.Space
	for _, d := range in.DstItems {
		if ip, ok := d.Single(); ok && sources[ip] {
			out = append(out, traffic.Space{Src: d, Dst: d, Service: svc})
		}
	}
	return out
}

func targetSlices(req query.Request, tr inventory.Trace, domain string, dst traffic.AddressSet, diagonal []traffic.Space) []requestPart {
	original := traffic.Space{Src: req.Src, Dst: dst, Service: req.Service}
	pieces := []traffic.Space{original}
	if domain == "" {
		for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
			pieces = partitionScopes(pieces, traffic.Space{Src: family, Dst: original.Dst, Service: req.Service})
			pieces = partitionScopes(pieces, traffic.Space{Src: original.Src, Dst: family, Service: req.Service})
		}
	}
	for boundary := range ClientScopeCuts(tr, original, domain) {
		if len(pieces) > maxScopeProofs {
			break
		}
		// A DNS-backed rule authorizes the name as a whole; known answers
		// cannot be converted to new IP permits.
		if domain != "" {
			boundary.Dst = original.Dst
		}
		if len(req.Applications) > 0 && req.Service.IsAny() {
			boundary.Service = original.Service
		}
		pieces = partitionScopes(pieces, boundary)
	}
	parts := make([]requestPart, 0, len(pieces))
	for _, piece := range pieces {
		parts = append(parts, removeSameHosts(req, domain, piece, diagonal)...)
	}
	return parts
}

func partitionScopes(pieces []traffic.Space, boundary traffic.Space) []traffic.Space {
	var next []traffic.Space
	for _, piece := range pieces {
		inside, rest := piece.Partition(boundary, next)
		next = rest
		if !inside.IsEmpty() {
			next = append(next, inside)
		}
	}
	return next
}

func removeSameHosts(req query.Request, domain string, piece traffic.Space, diagonal []traffic.Space) []requestPart {
	left := traffic.NewRegion(piece)
	var issue ReviewIssue
	for _, self := range diagonal {
		left = left.Subtract(self)
		if left.Len() > maxScopeProofs {
			issue = ReviewIssue{Code: ScopeLimit}
			break
		}
	}
	var out []requestPart
	for _, s := range left.Spaces() {
		r := req
		r.Src, r.Dst, r.Service, r.DstDomains = s.Src, s.Dst, s.Service, nil
		if domain != "" {
			r = r.ForDestinationDomain(domain, s.Dst)
		}
		out = append(out, requestPart{request: r, space: s, issue: issue, excludeSameEndpoint: issue.Code == ScopeLimit})
	}
	return out
}
