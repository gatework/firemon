package design

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/gatework/firemon"
)

// PlanKind tells what a plan is for, and so how a deployment of it is
// checked.
type PlanKind uint8

// Plan kinds.
const (
	PlanKindUnset PlanKind = iota
	// PlanKindAccess permits (and translates) an intent; after deployment
	// the intent must need no further change.
	PlanKindAccess
	// PlanKindCleanup removes or merges configuration without changing the
	// effective policy; after deployment the readback must equal the
	// prediction.
	PlanKindCleanup
	// PlanKindMigration builds a configuration for another device; it is
	// rendered, never deployed onto the source.
	PlanKindMigration
)

// String returns the kind name.
func (k PlanKind) String() string {
	switch k {
	case PlanKindUnset:
		return "unset"
	case PlanKindAccess:
		return "access"
	case PlanKindCleanup:
		return "cleanup"
	case PlanKindMigration:
		return "migration"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (k PlanKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// DeleteRule removes a security rule. Rule is the removed rule and Next
// the ID of the rule that followed it (empty: it was last), so that a
// rollback restores it in place.
type DeleteRule struct {
	Rule firemon.SecurityRuleSpec `json:"rule"`
	Next string                   `json:"next,omitempty"`
}

// DeleteAddress removes an address object.
type DeleteAddress struct {
	Address firemon.Address `json:"address"`
}

// DeleteAddressGroup removes an address group.
type DeleteAddressGroup struct {
	Group firemon.AddressGroup `json:"group"`
}

// DeleteService removes a service object.
type DeleteService struct {
	Service firemon.Service `json:"service"`
}

// DeleteServiceGroup removes a service group.
type DeleteServiceGroup struct {
	Group firemon.ServiceGroup `json:"group"`
}

// DeleteSchedule removes a schedule.
type DeleteSchedule struct {
	Schedule firemon.Schedule `json:"schedule"`
}

// ReduceRule removes object names from one field of a rule, the inverse of
// ExtendRule. It never empties a field, which would mean any.
type ReduceRule struct {
	RuleID string   `json:"rule_id"`
	Field  Field    `json:"field"`
	Names  []string `json:"names"`
}

// AddSchedule creates a schedule.
type AddSchedule struct {
	Schedule firemon.Schedule `json:"schedule"`
}

// String describes the change.
func (c DeleteRule) String() string { return "delete rule " + c.Rule.ID }

// String describes the change.
func (c DeleteAddress) String() string { return "delete address " + c.Address.Name }

// String describes the change.
func (c DeleteAddressGroup) String() string { return "delete address group " + c.Group.Name }

// String describes the change.
func (c DeleteService) String() string { return "delete service " + c.Service.Name }

// String describes the change.
func (c DeleteServiceGroup) String() string { return "delete service group " + c.Group.Name }

// String describes the change.
func (c DeleteSchedule) String() string { return "delete schedule " + c.Schedule.Name }

// String describes the change.
func (c ReduceRule) String() string {
	return "reduce rule " + c.RuleID + " " + c.Field.String() + " -= " + strings.Join(c.Names, ",")
}

// String describes the change.
func (c AddSchedule) String() string { return "add schedule " + c.Schedule.Name }

func (DeleteRule) change()         {}
func (DeleteAddress) change()      {}
func (DeleteAddressGroup) change() {}
func (DeleteService) change()      {}
func (DeleteServiceGroup) change() {}
func (DeleteSchedule) change()     {}
func (ReduceRule) change()         {}
func (AddSchedule) change()        {}

// ErrInUse reports a deletion of an object something still refers to, or
// a reduction that would empty a field.
var ErrInUse = errors.New("design: still in use")

// applyCleanup applies the cleanup changes; ok is false for other kinds.
func applyCleanup(cfg *firemon.Config, ch Change) (ok bool, err error) {
	switch c := ch.(type) {
	case DeleteRule:
		i := slices.IndexFunc(cfg.Rules, func(r firemon.SecurityRuleSpec) bool { return r.ID == c.Rule.ID })
		if i < 0 {
			return true, fmt.Errorf("%w %q", ErrUnknownRule, c.Rule.ID)
		}
		original := cfg.Rules[i]
		next := ""
		if i+1 < len(cfg.Rules) {
			next = cfg.Rules[i+1].ID
		}
		if original.HasUnrenderedAttributes() || c.Next != next || !reflect.DeepEqual(original, c.Rule) {
			return true, fmt.Errorf("%w: cannot restore rule %q in its original position", ErrPlanChanged, c.Rule.ID)
		}
		cfg.Rules = slices.Delete(cfg.Rules, i, i+1)
		delete(cfg.Source, firemon.SourceKey(firemon.SourceRule, c.Rule.ID))
	case DeleteAddress:
		return true, removeUnused(cfg, firemon.ObjectRef{Kind: firemon.ObjectKindAddress, Name: c.Address.Name}, func() error {
			return remove(&cfg.Addresses, c.Address, func(a firemon.Address) string { return a.Name })
		})
	case DeleteAddressGroup:
		return true, removeUnused(cfg, firemon.ObjectRef{Kind: firemon.ObjectKindAddressGroup, Name: c.Group.Name}, func() error {
			return remove(&cfg.AddressGroups, c.Group, func(g firemon.AddressGroup) string { return g.Name })
		})
	case DeleteService:
		return true, removeUnused(cfg, firemon.ObjectRef{Kind: firemon.ObjectKindService, Name: c.Service.Name}, func() error {
			return remove(&cfg.Services, c.Service, func(s firemon.Service) string { return s.Name })
		})
	case DeleteServiceGroup:
		return true, removeUnused(cfg, firemon.ObjectRef{Kind: firemon.ObjectKindServiceGroup, Name: c.Group.Name}, func() error {
			return remove(&cfg.ServiceGroups, c.Group, func(g firemon.ServiceGroup) string { return g.Name })
		})
	case DeleteSchedule:
		return true, removeUnused(cfg, firemon.ObjectRef{Kind: firemon.ObjectKindSchedule, Name: c.Schedule.Name}, func() error {
			return remove(&cfg.Schedules, c.Schedule, func(s firemon.Schedule) string { return s.Name })
		})
	case ReduceRule:
		return true, reduce(cfg, c)
	case AddSchedule:
		cfg.Schedules = append(cfg.Schedules, c.Schedule)
	default:
		return false, nil
	}
	return true, nil
}

func remove[T any](list *[]T, expected T, key func(T) string) error {
	name := key(expected)
	i := slices.IndexFunc(*list, func(v T) bool { return key(v) == name })
	if i < 0 {
		return fmt.Errorf("%w %q", ErrUnknownObject, name)
	}
	if !reflect.DeepEqual((*list)[i], expected) {
		return fmt.Errorf("%w: cannot restore object %q", ErrPlanChanged, name)
	}
	*list = slices.Delete(*list, i, i+1)
	return nil
}

// The renderer undoes a rule edit using the same names. Each must occur
// exactly once before removal and be absent before addition.
func validateRuleEdit(r *firemon.SecurityRuleSpec, field Field, names []string, removing bool) error {
	counts := make(map[string]int)
	switch field {
	case FieldSource, FieldDestination:
		refs := r.Source
		if field == FieldDestination {
			refs = r.Destination
		}
		for _, ref := range refs {
			if !ref.IsInline() {
				counts[ref.Name]++
			}
		}
	case FieldService:
		for _, name := range r.Services {
			counts[name]++
		}
	case FieldUnset:
		return fmt.Errorf("%w: missing rule field", ErrPlanChanged)
	}
	want := 0
	if removing {
		want = 1
	}
	for _, name := range names {
		if name == "" || counts[name] != want {
			return fmt.Errorf("%w: cannot restore rule %q %s member %q", ErrPlanChanged, r.ID, field, name)
		}
		counts[name] = -1 // Reject a second edit of the same member.
	}
	return nil
}

func reduce(cfg *firemon.Config, c ReduceRule) error {
	i := slices.IndexFunc(cfg.Rules, func(r firemon.SecurityRuleSpec) bool { return r.ID == c.RuleID })
	if i < 0 {
		return fmt.Errorf("%w %q", ErrUnknownRule, c.RuleID)
	}
	r := &cfg.Rules[i]
	if err := validateRuleEdit(r, c.Field, c.Names, true); err != nil {
		return err
	}
	drop := func(ref firemon.AddressRef) bool { return !ref.IsInline() && slices.Contains(c.Names, ref.Name) }
	switch c.Field {
	case FieldSource:
		kept := slices.DeleteFunc(slices.Clone(r.Source), drop)
		if len(kept) == 0 {
			return fmt.Errorf("%w: rule %s would match any source", ErrInUse, c.RuleID)
		}
		r.Source = kept
	case FieldDestination:
		kept := slices.DeleteFunc(slices.Clone(r.Destination), drop)
		if len(kept) == 0 {
			return fmt.Errorf("%w: rule %s would match any destination", ErrInUse, c.RuleID)
		}
		r.Destination = kept
	case FieldService:
		kept := slices.DeleteFunc(slices.Clone(r.Services), func(s string) bool { return slices.Contains(c.Names, s) })
		if len(kept) == 0 && len(r.ServiceEntries) == 0 {
			return fmt.Errorf("%w: rule %s would match any service", ErrInUse, c.RuleID)
		}
		r.Services = kept
	case FieldUnset:
		fallthrough
	default:
		return fmt.Errorf("design: reduce rule %q: invalid field %v", c.RuleID, c.Field)
	}
	delete(cfg.Source, firemon.SourceKey(firemon.SourceRule, c.RuleID))
	return nil
}

// removeUnused deletes an object only when nothing refers to it any more,
// as the device does.
func removeUnused(cfg *firemon.Config, o firemon.ObjectRef, del func() error) error {
	refs := firemon.ReferencesOf(cfg)
	if reason := refs.CleanupIssue(o); reason != "" {
		return fmt.Errorf("%w: %s: %s", ErrPlanChanged, o, reason)
	}
	if users := refs.Users(o); len(users) > 0 {
		return fmt.Errorf("%w: %s is used by %s %s", ErrInUse, o, users[0].Site, users[0].ID)
	}
	if err := del(); err != nil {
		return err
	}
	delete(cfg.Source, firemon.SourceKey(o.Kind.String(), o.Name))
	return nil
}

// ErrUnknownObject reports a deletion of an object the configuration does
// not have.
var ErrUnknownObject = errors.New("design: unknown object")
