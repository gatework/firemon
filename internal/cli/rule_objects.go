package cli

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
)

// ruleObjectSet keeps object definitions local to the evaluated device and ticket.
type ruleObjectSet struct {
	shown   map[string]bool
	native  map[string]bool
	created map[string]bool
}

func newRuleObjectSet(plan *design.Plan) *ruleObjectSet {
	s := &ruleObjectSet{native: make(map[string]bool), shown: make(map[string]bool), created: make(map[string]bool)}
	if plan == nil {
		return s
	}
	for _, change := range plan.Changes {
		switch c := change.(type) {
		case design.AddAddress:
			s.created[firemon.SourceKey(firemon.SourceAddress, c.Address.Name)] = true
		case design.AddAddressGroup:
			s.created[firemon.SourceKey(firemon.SourceAddress, c.Group.Name)] = true
		case design.AddService:
			s.created[firemon.SourceKey(firemon.SourceService, c.Service.Name)] = true
		case design.AddServiceGroup:
			s.created[firemon.SourceKey(firemon.SourceService, c.Group.Name)] = true
		case design.AddSchedule:
			s.created[firemon.SourceKey(firemon.SourceSchedule, c.Schedule.Name)] = true
		}
	}
	return s
}

// printBefore lists members before their group, so each definition precedes its use.
func (s *ruleObjectSet) printBefore(p *printer, indent string, r access.RuleDetail, planned bool) {
	started := false
	var visit func(kind, label string, obj access.Object)
	visit = func(kind, label string, obj access.Object) {
		if obj.Name == "" || obj.Reference != "" || wildcardObject(obj) || kind == firemon.SourceApplicationGroup && !obj.Group {
			return
		}
		for _, member := range obj.Members {
			visit(kind, label, member)
		}
		key := firemon.SourceKey(kind, obj.Name)
		created := planned && s.created[key]
		if created {
			// The snapshot may have referenced the same name before it was defined.
			key = "new:" + key
		}
		if s.shown[key] {
			return
		}
		s.shown[key] = true
		if !started {
			p.f("\n%s引用对象\n", indent)
			started = true
		}
		if obj.Group {
			label += "组"
		}
		if created {
			label = "新增" + label
		}
		p.f("%s  %s %s = %s\n", indent, label, obj.Name, objectDefinition(obj))
	}
	for _, list := range [][]access.Object{r.Source, r.Destination} {
		for _, obj := range list {
			visit(firemon.SourceAddress, "地址", obj)
		}
	}
	for _, obj := range r.Services {
		visit(firemon.SourceService, "服务", obj)
	}
	for _, obj := range r.ApplicationObjects {
		if obj.Group {
			visit(firemon.SourceApplicationGroup, "应用", obj)
		}
	}
	if r.Schedule != nil {
		visit(firemon.SourceSchedule, "时间计划", *r.Schedule)
	}
}

func objectDefinition(o access.Object) string {
	if o.Missing {
		return "配置中未定义"
	}
	parts := slices.Clone(o.Values)
	for _, member := range o.Members {
		parts = append(parts, ruleReference(member))
	}
	return cmp.Or(strings.Join(parts, "、"), "空")
}

// ruleReferences names the previously displayed definitions and keeps inline values in the rule.
func ruleReferences(objects []access.Object, negate bool) string {
	parts := make([]string, 0, len(objects))
	for _, obj := range objects {
		parts = append(parts, ruleReference(obj))
	}
	text := cmp.Or(strings.Join(parts, "、"), "任意")
	if negate {
		return "除 " + text + " 以外"
	}
	return text
}

func ruleReference(o access.Object) string {
	switch {
	case o.Reference == "cycle":
		return o.Name + "（循环引用，无法完整解析）"
	case o.Missing:
		return o.Name + "（配置中未定义）"
	case wildcardObject(o):
		if len(o.Values) == 1 && o.Name == o.Values[0] {
			return o.Name
		}
		return o.Name + "（" + strings.Join(o.Values, "、") + "）"
	case o.Name == "":
		return cmp.Or(strings.Join(o.Values, "、"), "空")
	default:
		return o.Name
	}
}

// Only conventional wildcard values can stay inline. Some devices declare
// Any as IPv4-only or even reuse the name for a restricted object.
func wildcardObject(o access.Object) bool {
	if !strings.EqualFold(o.Name, "any") || o.Missing || o.Group || len(o.Members) != 0 {
		return false
	}
	switch len(o.Values) {
	case 1:
		return o.Values[0] == "any" || o.Values[0] == "0.0.0.0/0" || o.Values[0] == "::/0"
	case 2:
		return slices.Contains(o.Values, "0.0.0.0/0") && slices.Contains(o.Values, "::/0")
	default:
		return false
	}
}

// nativeLines deduplicates by object identity, never by individual lines.
// Several blocks can legitimately contain identical members and terminators.
func (s *ruleObjectSet) nativeLines(r access.RuleDetail) []string {
	if s == nil || len(r.NativeObjects) == 0 {
		return r.ObjectLines
	}
	var lines []string
	for _, block := range r.NativeObjects {
		if !s.native[block.Key] {
			lines = append(lines, block.Lines...)
			s.native[block.Key] = true
		}
	}
	return lines
}

// Keep matching paths local to each rule and operand. A shared address object
// can account for different values in the source and destination dimensions.
func printMatchedObjects(p *printer, indent string, r access.RuleDetail) {
	for _, field := range []struct {
		label   string
		objects []access.Object
	}{
		{"源地址", r.Source}, {"目的地址", r.Destination}, {"服务", r.Services}, {"应用", r.ApplicationObjects},
	} {
		var matches []string
		for _, obj := range field.objects {
			matches = appendObjectMatches(matches, nil, obj)
		}
		if len(matches) > 0 {
			p.f("%s%s命中：%s\n", indent, field.label, strings.Join(matches, "；"))
		}
	}
}

func appendObjectMatches(matches, path []string, obj access.Object) []string {
	if !obj.Matched || obj.Reference != "" || wildcardObject(obj) {
		return matches
	}
	if obj.Name != "" {
		path = append(path, obj.Name)
	}
	if len(obj.MatchedValues) > 0 {
		values := strings.Join(obj.MatchedValues, "、")
		switch {
		case len(path) == 0:
			matches = append(matches, values)
		case values == obj.Name:
			matches = append(matches, strings.Join(path, " → "))
		default:
			matches = append(matches, strings.Join(path, " → ")+" = "+values)
		}
	}
	for _, m := range obj.Members {
		matches = appendObjectMatches(matches, path, m)
	}
	return matches
}
