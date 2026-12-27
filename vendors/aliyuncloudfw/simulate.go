package aliyuncloudfw

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon/traffic"
)

func sorted[T cmp.Ordered](items []T) []T {
	if len(items) == 0 {
		return nil
	}
	v := slices.Clone(items)
	slices.Sort(v)
	return v
}

func cleanRule(r Rule) Rule {
	r.Raw = nil
	r.HitTimes = 0
	r.HitLastTime = 0
	r.Applications = sorted(r.Applications)
	r.Unsupported = sorted(r.Unsupported)
	r.RepeatDays = sorted(r.RepeatDays)
	// The API may return a single port either as N or N/N and omit the
	// documented permanent schedule. Canonicalize equivalent provider encodings.
	if r.RepeatType == "" || strings.EqualFold(r.RepeatType, "Permanent") {
		r.RepeatType = "Permanent"
	}
	if r.DestPortType == "port" && r.DestPort != "" {
		if p, err := traffic.ParsePortRange(strings.ReplaceAll(r.DestPort, "/", "-")); err == nil {
			r.DestPort = fmt.Sprintf("%d/%d", p.Low, p.High)
		}
	}
	// The domain resolution mechanism is active only for domain selectors or
	// domain address books. An SDK default sent back for a CIDR-only rule is inert.
	if r.SourceType == "net" && r.DestinationType == "net" {
		r.DomainResolveType = ""
	}
	return r
}
func cleanBook(b Book) Book { b.Raw = nil; b.Members = sorted(b.Members); return b }

// Fingerprint hashes the target, complete ACL order, object values and protection
// evidence. Pagination, observations, counters and other volatile metadata are excluded.
func (s Snapshot) Fingerprint() (string, error) {
	rules, err := s.orderedRules()
	if err != nil {
		return "", err
	}
	if _, err := s.bookIndex(); err != nil {
		return "", err
	}
	s.Rules = rules
	for i, r := range rules {
		s.Rules[i] = cleanRule(r)
	}
	s.Books = slices.Clone(s.Books)
	for i, b := range s.Books {
		s.Books[i] = cleanBook(b)
	}
	slices.SortFunc(s.Books, func(a, b Book) int { return cmp.Compare(a.UUID, b.UUID) })
	s.ObservedAt = time.Time{}
	s.StrictEIPs = sorted(s.StrictEIPs)
	s.Protection = slices.Clone(s.Protection)
	slices.SortFunc(s.Protection, func(a, b Protection) int {
		return cmp.Or(cmp.Compare(a.Region, b.Region), cmp.Compare(a.ParentID, b.ParentID), cmp.Compare(a.ResourceID, b.ResourceID), cmp.Compare(a.Address, b.Address), cmp.Compare(a.Status, b.Status))
	})
	s.NATMappings = slices.Clone(s.NATMappings)
	slices.SortFunc(s.NATMappings, func(a, b NATMapping) int { return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID)) })
	data, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Matches compares a simulated snapshot with a read-back after substituting
// authoritative create-response UUIDs for the simulation's symbolic identities.
func Matches(expected, observed Snapshot, bindings map[string]string) (bool, error) {
	resolve := func(id string) (string, error) {
		ref, ok := strings.CutPrefix(id, "$")
		if !ok {
			return id, nil
		}
		remoteID, ok := bindings[ref]
		if !ok || remoteID == "" || strings.HasPrefix(remoteID, "$") {
			return "", fmt.Errorf("cloudfw: missing receipt for %q", id)
		}
		return remoteID, nil
	}
	expected.Rules = slices.Clone(expected.Rules)
	for i, r := range expected.Rules {
		id, err := resolve(r.UUID)
		if err != nil {
			return false, err
		}
		expected.Rules[i].UUID = id
	}
	expected.Books = slices.Clone(expected.Books)
	for i, b := range expected.Books {
		id, err := resolve(b.UUID)
		if err != nil {
			return false, err
		}
		expected.Books[i].UUID = id
	}
	a, err := expected.Fingerprint()
	if err != nil {
		return false, err
	}
	b, err := observed.Fingerprint()
	if err != nil {
		return false, err
	}
	return a == b, nil
}

func validRef(s string) bool {
	if len(s) < 1 || len(s) > 96 {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func (o Operation) validate() error {
	if o.Kind != "policy" && o.Kind != "book" {
		return fmt.Errorf("unknown operation kind %q", o.Kind)
	}
	if o.Kind == "book" && (o.Before != "" || o.Verb == "move") {
		return fmt.Errorf("address books are unordered")
	}
	payload := o.Verb == "create" || o.Verb == "update"
	if (o.Rule != nil) != (payload && o.Kind == "policy") || (o.Book != nil) != (payload && o.Kind == "book") {
		return fmt.Errorf("invalid %s %s payload", o.Verb, o.Kind)
	}
	switch o.Verb {
	case "create":
		if !validRef(o.Ref) || o.UUID != "" {
			return fmt.Errorf("create needs a unique symbolic ref")
		}
	case "update", "delete", "move":
		if o.UUID == "" || o.Ref != "" {
			return fmt.Errorf("%s needs an existing UUID", o.Verb)
		}
	default:
		return fmt.Errorf("unknown operation %q", o.Verb)
	}
	if o.Verb != "create" && o.Verb != "move" && o.Before != "" {
		return fmt.Errorf("use move to change the priority")
	}
	if o.Rule != nil && (o.Rule.UUID != "" || o.Rule.Order != 0 || len(o.Rule.Raw) > 0 || o.Rule.HitTimes != 0 || o.Rule.HitLastTime != 0) {
		return fmt.Errorf("policy identity, priority and observations cannot be supplied in the body")
	}
	if o.Book != nil && (o.Book.UUID != "" || len(o.Book.Raw) > 0) {
		return fmt.Errorf("book identity and observations cannot be supplied in the body")
	}
	return nil
}

func (o Operation) validateBody() error {
	if err := o.validate(); err != nil {
		return err
	}
	if o.Rule != nil && strings.TrimSpace(o.Rule.Description) == "" || o.Book != nil && strings.TrimSpace(o.Book.Description) == "" {
		return fmt.Errorf("cloudfw: description required for %s %s", o.Verb, o.Kind)
	}
	return nil
}

func bookUsed(rules []Rule, name string) bool {
	for _, r := range rules {
		if (strings.EqualFold(r.SourceType, "group") && r.Source == name) || (strings.EqualFold(r.DestinationType, "group") && r.Destination == name) || (strings.EqualFold(r.DestPortType, "group") && r.DestPortGroup == name) {
			return true
		}
	}
	return false
}

func validBook(b Book) error {
	if b.Dynamic || b.Name == "" || !slices.Contains([]string{"ip", "ipv6", "port"}, b.Type) || len(b.Members) == 0 {
		return fmt.Errorf("expected a nonempty static IP or port book")
	}
	for _, m := range b.Members {
		if b.Type == "port" {
			if _, ok := ports(Rule{Proto: "TCP", DestPortType: "port", DestPort: m}, nil); !ok {
				return fmt.Errorf("invalid port %q", m)
			}
			continue
		}
		e, ok := cidr(m)
		if !ok || e.Prefix.Addr().Is6() != (b.Type == "ipv6") {
			return fmt.Errorf("invalid %s member %q", b.Type, m)
		}
	}
	return nil
}

func applyBook(s *Snapshot, o Operation, id string) (Operation, error) {
	idx := slices.IndexFunc(s.Books, func(b Book) bool { return b.UUID == id })
	inverse := Operation{Kind: "book", UUID: id}
	switch o.Verb {
	case "create", "update":
		b := *o.Book
		if err := validBook(b); err != nil {
			return Operation{}, err
		}
		for _, book := range s.Books {
			if book.Name == b.Name && book.UUID != id {
				return Operation{}, fmt.Errorf("book name %q already exists", b.Name)
			}
		}
		b.UUID = id
		if o.Verb == "create" && idx < 0 {
			if bookUsed(s.Rules, b.Name) {
				return Operation{}, fmt.Errorf("unresolved existing reference to book %q", b.Name)
			}
			s.Books = append(s.Books, b)
			inverse.Verb = "delete"
			return inverse, nil
		}
		if o.Verb == "update" && idx >= 0 && s.Books[idx].Name == b.Name {
			old := cleanBook(s.Books[idx])
			old.UUID = ""
			inverse.Verb = "update"
			inverse.Book = &old
			s.Books[idx] = b
			return inverse, nil
		}
	case "delete":
		if idx >= 0 {
			b := s.Books[idx]
			if bookUsed(s.Rules, b.Name) {
				return Operation{}, fmt.Errorf("book %q is referenced", b.Name)
			}
			s.Books = slices.Delete(s.Books, idx, idx+1)
			b = cleanBook(b)
			b.UUID = ""
			return Operation{Verb: "create", Kind: "book", Ref: restoreRef(id), Book: &b}, nil
		}
	}
	return Operation{}, fmt.Errorf("cannot %s book %q", o.Verb, id)
}

func restoreRef(id string) string {
	if ref, ok := strings.CutPrefix(id, "$"); ok {
		return ref
	}
	sum := sha256.Sum256([]byte(id))
	return "restore-" + hex.EncodeToString(sum[:8])
}

func applyRule(s *Snapshot, o Operation, id string) (Operation, error) {
	find := func(uuid string) int { return slices.IndexFunc(s.Rules, func(r Rule) bool { return r.UUID == uuid }) }
	idx := find(id)
	inverse := Operation{Kind: "policy", UUID: id}
	if (idx >= 0) == (o.Verb == "create") {
		return inverse, fmt.Errorf("cannot %s policy %q", o.Verb, id)
	}
	var old Rule
	if idx >= 0 {
		old = cleanRule(s.Rules[idx])
		old.UUID = ""
		old.Order = 0
	}
	next := ""
	if idx >= 0 && idx+1 < len(s.Rules) {
		next = s.Rules[idx+1].UUID
	}
	var changed Rule
	switch o.Verb {
	case "update":
		changed = *o.Rule
		changed.UUID = id
		s.Rules[idx] = changed
		inverse.Verb = "update"
		inverse.Rule = &old
		return inverse, nil
	case "delete":
		s.Rules = slices.Delete(s.Rules, idx, idx+1)
		return Operation{Verb: "create", Kind: "policy", Ref: restoreRef(id), Before: next, Rule: &old}, nil
	case "create":
		changed = *o.Rule
		changed.UUID = id
		inverse.Verb = "delete"
	case "move":
		changed = s.Rules[idx]
		s.Rules = slices.Delete(s.Rules, idx, idx+1)
		inverse.Verb = "move"
		inverse.Before = next
	}
	at := len(s.Rules)
	if o.Before != "" {
		at = find(o.Before)
		if at < 0 {
			return inverse, fmt.Errorf("missing priority anchor %q", o.Before)
		}
	}
	s.Rules = slices.Insert(s.Rules, at, changed)
	return inverse, nil
}

// Simulate applies typed changes to a private copy and builds the inverse in
// reverse dependency order. An API create is represented as $ref until read-back.
func Simulate(s Snapshot, script Script) (Snapshot, Script, error) {
	rollback := Script{Target: s.Target}
	if err := s.Target.Validate(); err != nil {
		return Snapshot{}, Script{}, err
	}
	if s.Target != script.Target || !s.Complete {
		return Snapshot{}, Script{}, fmt.Errorf("cloudfw: target mismatch or incomplete baseline")
	}
	var err error
	s.Rules, err = s.orderedRules()
	if err != nil {
		return Snapshot{}, Script{}, err
	}
	if _, err = s.bookIndex(); err != nil {
		return Snapshot{}, Script{}, err
	}
	s.Books = slices.Clone(s.Books)
	refs := map[string]bool{}
	for _, r := range s.Rules {
		refs[r.UUID] = true
	}
	for _, b := range s.Books {
		refs[b.UUID] = true
	}
	for i, o := range script.Operations {
		if err = o.validateBody(); err != nil {
			return Snapshot{}, Script{}, fmt.Errorf("cloudfw: operation %d: %w", i+1, err)
		}
		id := o.UUID
		if o.Verb == "create" {
			id = "$" + o.Ref
			if refs[id] {
				return Snapshot{}, Script{}, fmt.Errorf("cloudfw: duplicate creation ref %q", o.Ref)
			}
			refs[id] = true
		}
		var inv Operation
		if o.Kind == "book" {
			inv, err = applyBook(&s, o, id)
		} else {
			inv, err = applyRule(&s, o, id)
		}
		if err != nil {
			return Snapshot{}, Script{}, fmt.Errorf("cloudfw: operation %d: %w", i+1, err)
		}
		rollback.Operations = append(rollback.Operations, inv)
	}
	if len(script.Operations) > 0 {
		for i := range s.Rules {
			s.Rules[i].Order = i + 1
		}
	}
	slices.Reverse(rollback.Operations)
	return s, rollback, nil
}
