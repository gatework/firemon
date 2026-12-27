package firemon

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
)

// Fingerprint returns a digest of the policy-relevant configuration: every
// field of Config, including diagnostic gaps that prevent evaluation, with declaration order ignored where
// it carries no meaning (objects, zones, interfaces, routes) and kept where
// it does (rules, NAT). Two configurations with the same
// fingerprint compile to the same firewall. Design plans record it as their
// baseline so deployment can detect configuration drift.
func (fw *Firewall) Fingerprint() string { return fw.fingerprint }

func fingerprint(cfg *Config) (string, error) {
	// Sorting changes only the order of top-level entries. Keep rules and
	// nested values read-only and copy only the slices we rearrange.
	c := *cfg
	c.Diagnostics = nil
	for _, d := range cfg.Diagnostics {
		if d.BlocksEvaluation() {
			c.Diagnostics = append(c.Diagnostics, Diagnostic{Reason: d.Reason, Impact: d.Impact})
		}
	}
	slices.SortFunc(c.Diagnostics, func(a, b Diagnostic) int {
		return cmp.Or(cmp.Compare(a.Impact, b.Impact), cmp.Compare(a.Reason, b.Reason))
	})
	c.Diagnostics = slices.Compact(c.Diagnostics)
	c.Source = nil // how the text is written does not change the firewall
	c.Declarations = declarationIdentity(cfg.Declarations)
	byName := func(a, b string) int { return strings.Compare(a, b) }
	c.VirtualRouters = sortedForFingerprint(c.VirtualRouters, func(a, b VirtualRouter) int { return byName(a.Name, b.Name) })
	c.Zones = sortedForFingerprint(c.Zones, func(a, b Zone) int { return byName(a.Name, b.Name) })
	c.Interfaces = sortedForFingerprint(c.Interfaces, func(a, b Interface) int { return byName(a.Name, b.Name) })
	c.Addresses = sortedForFingerprint(c.Addresses, func(a, b Address) int { return byName(a.Name, b.Name) })
	c.AddressGroups = sortedForFingerprint(c.AddressGroups, func(a, b AddressGroup) int { return byName(a.Name, b.Name) })
	c.Services = sortedForFingerprint(c.Services, func(a, b Service) int { return byName(a.Name, b.Name) })
	c.ServiceGroups = sortedForFingerprint(c.ServiceGroups, func(a, b ServiceGroup) int { return byName(a.Name, b.Name) })
	c.Schedules = sortedForFingerprint(c.Schedules, func(a, b Schedule) int { return byName(a.Name, b.Name) })
	c.RuleGroups = sortedForFingerprint(c.RuleGroups, func(a, b RuleGroup) int { return byName(a.ID, b.ID) })
	if c.Semantics.NATOrder == NATOrderSeparate {
		// Device readback groups declarations by router and native table.
		// Only the order inside each group participates in first match.
		c.NATRules = slices.Clone(c.NATRules)
		slices.SortStableFunc(c.NATRules, func(a, b NATRuleSpec) int {
			return cmp.Or(byName(c.Semantics.NATTableRouter(a.VirtualRouter), c.Semantics.NATTableRouter(b.VirtualRouter)),
				cmp.Compare(a.TableSide(), b.TableSide()))
		})
		c.StaticMappings = slices.Clone(c.StaticMappings)
		slices.SortStableFunc(c.StaticMappings, func(a, b StaticMappingSpec) int {
			return byName(c.Semantics.NATTableRouter(a.VirtualRouter), c.Semantics.NATTableRouter(b.VirtualRouter))
		})
	}
	c.Routes = sortedForFingerprint(c.Routes, func(a, b Route) int {
		return cmp.Or(byName(a.VirtualRouter, b.VirtualRouter), byName(a.Destination.String(), b.Destination.String()),
			byName(a.NextHop.String(), b.NextHop.String()), byName(a.Interface, b.Interface),
			byName(a.NextVirtualRouter, b.NextVirtualRouter), cmp.Compare(a.Distance, b.Distance),
			cmp.Compare(a.Metric, b.Metric), compareBool(a.Discard, b.Discard), slices.Compare(a.Objects, b.Objects))
	})
	c.PolicyBindings = sortedForFingerprint(c.PolicyBindings, func(a, b PolicyBinding) int {
		return cmp.Or(byName(a.Policy, b.Policy), byName(a.Zone, b.Zone), byName(a.Interface, b.Interface))
	})
	raw, err := json.Marshal(&c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func sortedForFingerprint[T any](values []T, compare func(T, T) int) []T {
	if len(values) < 2 {
		return values
	}
	values = slices.Clone(values)
	slices.SortFunc(values, compare)
	return values
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

// Scope and hidden declarations change whether an object can be removed.
// Preserve their semantic fields, never their raw text or source ordering.
func declarationIdentity(d *Declarations) *Declarations {
	if d == nil || len(d.Shared)+len(d.Unrestorable) == 0 {
		return nil
	}
	compare := func(a, b ObjectRef) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Name, b.Name))
	}
	out := *d
	out.Shared = slices.Clone(d.Shared)
	for i := range out.Shared {
		out.Shared[i].Lines = nil
	}
	slices.SortFunc(out.Shared, func(a, b SharedDeclaration) int { return compare(a.ObjectRef, b.ObjectRef) })
	out.Unrestorable = sortedForFingerprint(d.Unrestorable, compare)
	return &out
}
