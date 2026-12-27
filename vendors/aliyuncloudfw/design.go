package aliyuncloudfw

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

func intentAction(i Intent) (string, error) {
	switch strings.ToLower(i.Action) {
	case "", "allow", "accept", "permit":
		return "accept", nil
	case "drop", "deny":
		return "drop", nil
	case "monitor", "log":
		return "log", nil
	default:
		return "", fmt.Errorf("cloudfw: unsupported action %q", i.Action)
	}
}

func reaches(s Snapshot, d Decision, i Intent, action string) bool {
	if d.Verdict == "indeterminate" || d.Verdict == "partial" || (d.Default && (i.RequireExplicit || action != "accept")) {
		return false
	}
	if action == "drop" {
		return d.Verdict == "denied"
	}
	if d.Verdict != "allowed" {
		return false
	}
	if action == "log" {
		for _, id := range d.Matches {
			n := slices.IndexFunc(s.Rules, func(r Rule) bool { return r.UUID == id })
			if n < 0 || !strings.EqualFold(s.Rules[n].Action, "log") {
				return false
			}
		}
	}
	return true
}

// Check the original first matches even for an edited script. Verification
// of the effective result alone cannot establish authorization to bypass a drop.
func checkDenyOverride(s Snapshot, d Decision, i Intent, action string) error {
	if i.OverrideDeny || action == "drop" {
		return nil
	}
	for _, r := range s.Rules {
		if strings.EqualFold(r.Action, "drop") && slices.Contains(d.Matches, r.UUID) {
			return fmt.Errorf("cloudfw: 策略 %s 明确拒绝申请流量，需单独批准拒绝例外（--override-deny）", r.UUID)
		}
	}
	return nil
}

// Design generates exact first-match changes only after a determinate observation.
// A covered default permit needs no rule unless explicitly requested.
func Design(s Snapshot, i Intent) (Script, error) {
	return DesignContext(context.Background(), s, i)
}

// DesignContext plans and validates a policy change within the caller's budget.
func DesignContext(ctx context.Context, s Snapshot, i Intent) (Script, error) {
	script := Script{Target: s.Target}
	action, err := intentAction(i)
	if err != nil {
		return script, err
	}
	d, err := QueryContext(ctx, s, i)
	if err != nil {
		return script, err
	}
	if d.Verdict == "indeterminate" {
		return script, fmt.Errorf("cloudfw: 无法设计：%s", d.Reason)
	}
	if err := checkDenyOverride(s, d, i, action); err != nil {
		return script, err
	}
	if reaches(s, d, i, action) {
		return script, nil
	}
	space, err := intentSpace(s.Target, i)
	if err != nil {
		return script, err
	}
	// Insert above the first observed first match that conflicts with the intent.
	// Already-handled traffic above this point keeps its existing evidence.
	before := ""
	rules, _ := s.orderedRules()
	for _, r := range rules {
		if !slices.Contains(d.Matches, r.UUID) {
			continue
		}
		if !strings.EqualFold(r.Action, action) && !(action == "accept" && strings.EqualFold(r.Action, "log")) {
			before = r.UUID
			break
		}
	}
	for _, src := range space.Src.Prefixes() {
		for _, dst := range space.Dst.Prefixes() {
			for svc := range space.Service.All() {
				r := Rule{SourceType: "net", Source: src.String(), DestinationType: "net", Destination: dst.String(), Release: "true", Action: action, Applications: []string{"ANY"}, Description: cmp.Or(i.Description, "Firemon ACL"), RepeatType: "Permanent"}
				if err := setService(&r, svc, s.Target.IPVersion); err != nil {
					return Script{}, err
				}
				if len(script.Operations) >= 256 {
					return Script{}, fmt.Errorf("cloudfw: design exceeds 256 ACL operations")
				}
				script.Operations = append(script.Operations, Operation{Verb: "create", Kind: "policy", Ref: fmt.Sprintf("rule%d", len(script.Operations)+1), Before: before, Rule: &r})
			}
		}
	}
	if err := VerifyContext(ctx, s, script, i); err != nil {
		return Script{}, err
	}
	return script, nil
}

func setService(r *Rule, svc traffic.ServiceRange, ipVersion string) error {
	if !svc.Src.IsAny() {
		return fmt.Errorf("cloudfw: source ports unsupported")
	}
	switch {
	case svc.IsAnyProtocol() && svc.Dst.IsAny():
		r.Proto, r.DestPortType, r.DestPort = "ANY", "port", "0/65535"
	case svc.ProtocolLow == svc.ProtocolHigh && (svc.ProtocolLow == traffic.ProtocolTCP || svc.ProtocolLow == traffic.ProtocolUDP):
		r.Proto, r.DestPortType, r.DestPort = strings.ToUpper(svc.ProtocolLow.String()), "port", fmt.Sprintf("%d/%d", svc.Dst.Low, svc.Dst.High)
	case svc.ProtocolLow == traffic.ProtocolICMP && svc.ProtocolHigh == traffic.ProtocolICMP && svc.Dst.IsAny() && ipVersion == "4":
		r.Proto = "ICMP"
	default:
		return fmt.Errorf("cloudfw: service cannot be represented exactly: %v", svc)
	}
	return nil
}

// Verify replays every edit. All changed rule selectors, including the old
// selectors of updates and moves, must be exact subsets of the authorized
// traffic. Thus no intermediate step can affect an out-of-scope packet even
// when priority changes or an existing action is narrowed or reversed.
func Verify(s Snapshot, script Script, i Intent) error {
	return VerifyContext(context.Background(), s, script, i)
}

// VerifyContext checks cancellation before every replay step and decision.
func VerifyContext(ctx context.Context, s Snapshot, script Script, i Intent) error {
	action, err := intentAction(i)
	if err != nil {
		return err
	}
	if s.Target != script.Target {
		return fmt.Errorf("cloudfw: target differs from intent baseline")
	}
	before, err := QueryContext(ctx, s, i)
	if err != nil {
		return err
	}
	if before.Verdict == "indeterminate" {
		return fmt.Errorf("cloudfw: %s", before.Reason)
	}
	if err := checkDenyOverride(s, before, i, action); err != nil {
		return err
	}
	space, err := intentSpace(s.Target, i)
	if err != nil {
		return err
	}
	if len(script.Operations) > 256 {
		return fmt.Errorf("cloudfw: too many operations")
	}
	var added []string
	for _, op := range script.Operations {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, err := verifyOperation(s, op, action, space)
		if err != nil {
			return err
		}
		if op.Book != nil {
			added = append(added, op.Book.Name)
		}
		s = next
	}
	for _, name := range added {
		if !bookUsed(s.Rules, name) {
			return fmt.Errorf("cloudfw: new book %q is unused", name)
		}
	}
	after, err := QueryContext(ctx, s, i)
	if err != nil {
		return err
	}
	if !reaches(s, after, i, action) {
		return fmt.Errorf("cloudfw: post-change ACL does not prove %s for the complete intent", action)
	}
	return nil
}

func within(s Snapshot, id string, space traffic.Space) error {
	n := slices.IndexFunc(s.Rules, func(r Rule) bool { return r.UUID == id })
	if n < 0 {
		return fmt.Errorf("cloudfw: missing rule %q", id)
	}
	rule := s.Rules[n]
	rule.Order = 1
	s.Rules = []Rule{rule}
	var referenced []Book
	for _, book := range s.Books {
		if bookUsed(s.Rules, book.Name) {
			referenced = append(referenced, book)
		}
	}
	s.Books = referenced
	c, err := s.Config()
	if err != nil {
		return err
	}
	fw, err := firemon.Compile(c)
	if err != nil {
		return err
	}
	r, ok := fw.Rule(id)
	if !ok || !r.Decidable() || !space.ContainsSpace(r.Match()) {
		return fmt.Errorf("cloudfw: policy %q has unresolved conditions or affects traffic outside the work order", id)
	}
	return nil
}

func verifyOperation(s Snapshot, op Operation, action string, space traffic.Space) (Snapshot, error) {
	if err := op.validate(); err != nil {
		return Snapshot{}, err
	}
	if op.Kind == "book" {
		// A provider book can be shared by unrelated tables. Only introduction
		// of a fresh static book is provable from one collected boundary.
		if op.Verb != "create" {
			return Snapshot{}, fmt.Errorf("cloudfw: existing shared books cannot be modified under a single ACL intent")
		}
	} else {
		if op.Verb == "delete" {
			return Snapshot{}, fmt.Errorf("cloudfw: deleted provider policy UUID cannot be restored")
		}
		if op.Verb != "create" {
			if err := within(s, op.UUID, space); err != nil {
				return Snapshot{}, err
			}
		}
	}
	next, _, err := Simulate(s, Script{Target: s.Target, Operations: []Operation{op}})
	if err != nil {
		return Snapshot{}, err
	}
	if op.Kind == "policy" {
		id := op.UUID
		if op.Verb == "create" {
			id = "$" + op.Ref
		}
		if err = within(next, id, space); err != nil {
			return Snapshot{}, err
		}
		if op.Rule != nil && (op.Rule.Action != action || op.Rule.Release != "true") {
			return Snapshot{}, fmt.Errorf("cloudfw: edited policy must implement the requested action and be enabled")
		}
	}
	return next, nil
}
