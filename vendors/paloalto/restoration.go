package paloalto

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

// A service override affects device behavior outside the port-set model.
// An empty tag statement likewise supplies no reproducible definition.
func omittedAttribute(ref firemon.ObjectRef, attrs []word) bool {
	if len(attrs) == 0 {
		return true
	}
	if attrs[0].text == "tag" {
		return len(attrs) == 1 || len(attrs[1].values()) == 0
	}
	return ref.Kind == firemon.ObjectKindService && attrs[0].text == "protocol" &&
		slices.ContainsFunc(attrs, func(w word) bool { return w.text == "override" })
}

// checkRestoration checks only the candidates for object cleanup. A failure
// preserves the definition for queries but requires manual review for removal.
func (s *state) checkRestoration(ctx context.Context) error {
	cfg := s.cfg
	d := cfg.Declarations
	// Test declaration shape before a cleanup can be selected. Checking only
	// zero-reference objects would change metadata as rules are removed.
	check := func(kind firemon.ObjectKind, name string, ch design.Change) {
		if ctx.Err() != nil {
			return
		}
		if _, _, _, err := renderCleanup(ch); err != nil {
			d.Unrestorable = append(d.Unrestorable, firemon.ObjectRef{Kind: kind, Name: name})
		}
	}
	for _, a := range cfg.Addresses {
		if !a.Predefined && len(a.Invalid) == 0 {
			check(firemon.ObjectKindAddress, a.Name, design.DeleteAddress{Address: a})
		}
	}
	for _, g := range cfg.AddressGroups {
		if !g.Predefined && g.Filter == "" {
			check(firemon.ObjectKindAddressGroup, g.Name, design.DeleteAddressGroup{Group: g})
		}
	}
	for _, svc := range cfg.Services {
		if !svc.Predefined && len(svc.Invalid) == 0 {
			check(firemon.ObjectKindService, svc.Name, design.DeleteService{Service: svc})
		}
	}
	for _, g := range cfg.ServiceGroups {
		if !g.Predefined {
			check(firemon.ObjectKindServiceGroup, g.Name, design.DeleteServiceGroup{Group: g})
		}
	}
	for _, schedule := range cfg.Schedules {
		if schedule.Unsupported == "" {
			check(firemon.ObjectKindSchedule, schedule.Name, design.DeleteSchedule{Schedule: schedule})
		}
	}
	return ctx.Err()
}

// verifyRestoration checks both native command targets and re-parses each
// rollback using the device grammar. A replay by the same renderer alone
// would miss attributes silently omitted from both copies of the script.
func verifyRestoration(ch design.Change, forward, rollback []string) error {
	var ref firemon.ObjectRef
	var expected any
	loc := time.UTC
	switch c := ch.(type) {
	case design.DeleteRule:
		if !restoresRule(c, forward, rollback) {
			return fmt.Errorf("paloalto: rollback does not reproduce rule %q", c.Rule.ID)
		}
		return nil
	case design.DeleteAddress:
		ref, expected = firemon.ObjectRef{Kind: firemon.ObjectKindAddress, Name: c.Address.Name}, c.Address
	case design.DeleteAddressGroup:
		ref, expected = firemon.ObjectRef{Kind: firemon.ObjectKindAddressGroup, Name: c.Group.Name}, c.Group
	case design.DeleteService:
		ref, expected = firemon.ObjectRef{Kind: firemon.ObjectKindService, Name: c.Service.Name}, c.Service
	case design.DeleteServiceGroup:
		ref, expected = firemon.ObjectRef{Kind: firemon.ObjectKindServiceGroup, Name: c.Group.Name}, c.Group
	case design.DeleteSchedule:
		ref, expected = firemon.ObjectRef{Kind: firemon.ObjectKindSchedule, Name: c.Schedule.Name}, c.Schedule
		if len(c.Schedule.Windows) > 0 {
			loc = c.Schedule.Windows[0].Start.Location()
		}
	default:
		return nil
	}
	if len(forward) != 1 || !targetsObject(forward[0], "delete ", ref) {
		return fmt.Errorf("paloalto: inconsistent removal of %s", ref)
	}
	got := restoredObject(ref, rollback, loc)
	if !reflect.DeepEqual(got, expected) {
		return fmt.Errorf("paloalto: rollback does not reproduce %s", ref)
	}
	return nil
}

func targetsObject(line, prefix string, ref firemon.ObjectRef) bool {
	rest, ok := strings.CutPrefix(line, prefix)
	w, valid := splitWords(rest)
	return ok && valid && len(w) == 2 && w[0].text == ref.Kind.String() && w[1].text == ref.Name &&
		!strings.ContainsAny(line, "\r\n\x00")
}

// restoredObject parses a single declaration without inventory, predefined
// objects or another recursive restoration check.
func restoredObject(ref firemon.ObjectRef, lines []string, loc *time.Location) any {
	s := state{cfg: &firemon.Config{}, loc: loc}
	switch ref.Kind {
	case firemon.ObjectKindAddress:
		s.addresses = map[string]int{}
		s.hostBits = map[string]string{}
	case firemon.ObjectKindAddressGroup:
		s.groups = map[string]int{}
	case firemon.ObjectKindService:
		s.services = map[string]int{}
		s.servicePorts = map[string]servicePorts{}
	case firemon.ObjectKindServiceGroup:
		s.svcGroups = map[string]int{}
	case firemon.ObjectKindSchedule:
		s.schedules = map[string]int{}
	case firemon.ObjectKindUnset:
		return nil
	}
	for _, line := range lines {
		body, set := strings.CutPrefix(line, "set ")
		w, ok := splitWords(body)
		st := statement{words: w}
		actual, attrs, shared := st.object()
		if !ok || !set || shared || actual != ref || len(attrs) == 0 || strings.ContainsAny(line, "\r\n\x00") {
			return nil
		}
		s.dispatch(st)
	}
	if len(s.cfg.Diagnostics) > 0 || len(lines) == 0 {
		return nil
	}
	switch ref.Kind {
	case firemon.ObjectKindAddress:
		return s.cfg.Addresses[0]
	case firemon.ObjectKindAddressGroup:
		return s.cfg.AddressGroups[0]
	case firemon.ObjectKindService:
		svc := s.cfg.Services[0]
		ports := s.servicePorts[ref.Name]
		svc.Entries = ports.entries()
		return svc
	case firemon.ObjectKindServiceGroup:
		return s.cfg.ServiceGroups[0]
	case firemon.ObjectKindSchedule:
		return s.cfg.Schedules[0]
	case firemon.ObjectKindUnset:
		return nil
	}
	return nil
}

// restoresRule checks the native rule target, all restored attributes and
// the move before its original successor. Numeric object names must be
// present during the readback to avoid treating them as inline addresses.
func restoresRule(c design.DeleteRule, forward, rollback []string) bool {
	const base = "rulebase security rules "
	expected := c.Rule
	if len(forward) != 1 || expected.ID == "" || multilineValue(expected.ID) || multilineValue(c.Next) {
		return false
	}
	target, ok := strings.CutPrefix(forward[0], "delete "+base)
	names, valid := splitWords(target)
	if !ok || !valid || len(names) != 1 || names[0].text != expected.ID {
		return false
	}
	if c.Next != "" {
		if len(rollback) == 0 {
			return false
		}
		move, ok := strings.CutPrefix(rollback[len(rollback)-1], "move "+base)
		w, valid := splitWords(move)
		if !ok || !valid || len(w) != 3 || w[0].text != expected.ID || w[1].text != "before" || w[2].text != c.Next {
			return false
		}
		rollback = rollback[:len(rollback)-1]
	}
	s := state{cfg: &firemon.Config{}, security: newRulebook(), addresses: map[string]int{}}
	for _, operand := range expected.ObjectOperands() {
		if operand.Kind == firemon.ObjectKindAddress {
			s.addresses[operand.Name] = 0
		}
	}
	for _, line := range rollback {
		body, ok := strings.CutPrefix(line, "set ")
		w, valid := splitWords(body)
		if !ok || !valid || !strings.HasPrefix(body, base) || len(w) < 5 || w[3].text != expected.ID || multilineValue(line) {
			return false
		}
		s.dispatch(statement{words: w})
	}
	s.buildSecurityRules()
	if expected.Name == "" {
		expected.Name = expected.ID
	}
	return len(s.cfg.Diagnostics) == 0 && len(s.cfg.Rules) == 1 && reflect.DeepEqual(expected, s.cfg.Rules[0])
}
