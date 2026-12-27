package query

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

type dnsObservation struct {
	name       string
	ips        []netip.Addr
	addresses  traffic.AddressSet
	start, end time.Time
}

func observations(records []firemon.DeviceDNSRecord) []dnsObservation {
	var out []dnsObservation
	for _, r := range records {
		name := traffic.NormalizeDomain(r.Name)
		if name == "" || strings.Contains(name, "*") {
			continue
		}
		obs := dnsObservation{name: name, start: r.ObservedAt, end: r.ExpiresAt}
		// An invalid newer answer must still supersede an older observation.
		if r.Valid() {
			obs.ips = slices.Clone(r.Addresses)
			obs.addresses = dnsAddresses(r.Addresses)
		}
		out = append(out, obs)
	}
	return out
}

// dnsView holds one immutable compilation per member engine, shared with
// its At views. Repeated placement and replay at the same instant avoid
// recompiling the whole rulebase. A changed instant or new evidence misses.
// Concurrent misses may compile independently so no request waits for a peer.
type dnsView struct {
	at     time.Time
	engine *Engine
}

// atDNS binds only device observations. The client's lookup determines the
// packet destination and never fills in a missing device cache entry.
func (e *Engine) atDNS(at time.Time) *Engine {
	if e.dnsView == nil {
		return e
	}
	if cached := e.dnsView.Load(); cached != nil && cached.at.Equal(at) {
		return cached.engine
	}
	answers := make(map[string]traffic.AddressSet)
	latest := make(map[string]dnsObservation)
	for _, r := range e.deviceDNS {
		answers[r.name] = traffic.AddressSet{}
		prev, ok := latest[r.name]
		if r.start.IsZero() || at.Before(r.start) || ok && r.start.Before(prev.start) {
			continue
		}
		if ok && r.start.Equal(prev.start) && (!r.addresses.Equal(prev.addresses) || !r.end.Equal(prev.end)) {
			// Conflicting snapshots with the same timestamp are unusable.
			r.addresses = traffic.AddressSet{}
		}
		latest[r.name] = r
	}
	for name, r := range latest {
		if at.Before(r.end) && !r.addresses.IsEmpty() {
			answers[name] = r.addresses
		}
	}
	if len(answers) == 0 {
		return e
	}
	bound := New(e.fw.WithDeviceDNS(answers), Options{
		Now: func() time.Time { return at }, MaxSpaces: e.max, MaxPaths: e.maxPaths,
		Schedules: e.schedules, Activity: e.activity,
	})
	bound.activeDNS = latest
	e.dnsView.Store(&dnsView{at: at, engine: bound})
	return bound
}

// DNSExclusion identifies the security rule selector ruled out by an
// observed answer. Name refers to the corresponding Path.DeviceDNS record.
type DNSExclusion struct {
	RuleID     string `json:"rule_id"`
	RuleNumber int    `json:"rule_number"`
	Side       string `json:"side"`
	Name       string `json:"name"`
}

// Only visit names on rules reached by first-match evaluation, and only
// when the other operands still admit some undecided traffic.
func (ev *evaluator) recordDNS(r *firemon.SecurityRule, bound traffic.Space, active map[string]dnsObservation) {
	src, dst := r.DeviceDNSNames()
	if len(src)+len(dst) == 0 {
		return
	}
	hit := ev.reaches(bound)
	withoutSrc, withoutDst := bound, bound
	withoutSrc.Src, withoutDst.Dst = traffic.AnyAddress(), traffic.AnyAddress()
	srcRelevant := len(src) > 0 && (hit || ev.reaches(withoutSrc))
	dstRelevant := len(dst) > 0 && (hit || ev.reaches(withoutDst))
	if !srcRelevant && !dstRelevant && len(src) > 0 && len(dst) > 0 {
		// If both DNS selectors exclude the packet, relaxing only one
		// still misses. Preserve both observations when the service and
		// the earlier first-match decisions leave a candidate.
		withoutSrc.Dst = traffic.AnyAddress()
		srcRelevant = ev.reaches(withoutSrc)
		dstRelevant = srcRelevant
	}
	if srcRelevant {
		ev.recordAnswers(r, src, "source", hit, active)
	}
	if dstRelevant {
		ev.recordAnswers(r, dst, "destination", hit, active)
	}
}

func (ev *evaluator) recordAnswers(r *firemon.SecurityRule, names []string, side string, hit bool, active map[string]dnsObservation) {
	p := ev.path
	if ev.dnsSeen == nil {
		ev.dnsSeen = make(map[string]bool)
	}
	for _, name := range names {
		if !ev.dnsSeen[name] {
			obs := active[name]
			p.DeviceDNS = append(p.DeviceDNS, firemon.DeviceDNSRecord{Name: name, Addresses: slices.Clone(obs.ips), ObservedAt: obs.start, ExpiresAt: obs.end})
			ev.dnsSeen[name] = true
		}
		if !hit {
			p.DNSExclusions = append(p.DNSExclusions, DNSExclusion{RuleID: r.ID(), RuleNumber: r.RuleNumber(), Side: side, Name: name})
		}
	}
}
