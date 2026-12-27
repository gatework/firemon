package paloalto

import (
	"strings"

	"github.com/gatework/firemon"
)

func (st statement) localWords() ([]word, bool) {
	w := st.words
	switch {
	case len(w) > 0 && w[0].text == "shared":
		return w[1:], true
	case len(w) > 1 && w[0].text == "vsys":
		return w[2:], false
	default:
		return w, false
	}
}

// object returns the declared symbol and its attributes before shared/local
// selection. Address groups and addresses share one native name space.
func (st statement) object() (firemon.ObjectRef, []word, bool) {
	w, shared := st.localWords()
	if len(w) < 2 {
		return firemon.ObjectRef{}, nil, false
	}
	var kind firemon.ObjectKind
	switch w[0].text {
	case "address":
		kind = firemon.ObjectKindAddress
	case "address-group":
		kind = firemon.ObjectKindAddressGroup
	case "service":
		kind = firemon.ObjectKindService
	case "service-group":
		kind = firemon.ObjectKindServiceGroup
	case "schedule":
		kind = firemon.ObjectKindSchedule
	default:
		return firemon.ObjectRef{}, nil, false
	}
	return firemon.ObjectRef{Kind: kind, Name: w[1].text}, w[2:], shared
}

func namespace(ref firemon.ObjectRef) firemon.ObjectRef {
	switch ref.Kind {
	case firemon.ObjectKindUnset, firemon.ObjectKindAddress, firemon.ObjectKindService, firemon.ObjectKindSchedule:
	case firemon.ObjectKindAddressGroup:
		ref.Kind = firemon.ObjectKindAddress
	case firemon.ObjectKindServiceGroup:
		ref.Kind = firemon.ObjectKindService
	}
	return ref
}

func (s *state) rawLines(st statement) []string {
	lines := make([]string, 0, st.last-st.first+1)
	for n := st.first; n <= st.last; n++ {
		line, ok := s.content.Line(n)
		if ok {
			lines = append(lines, strings.TrimRight(line.Raw, "\r\n"))
		}
	}
	return lines
}

func (s *state) recordShared(index map[firemon.ObjectRef]int, ports map[string]servicePorts, badService map[string]bool, ref firemon.ObjectRef, attrs []word, st statement, shadowed bool) {
	d := s.cfg.Declarations
	i, ok := index[ref]
	if !ok {
		i = len(d.Shared)
		index[ref] = i
		d.Shared = append(d.Shared, firemon.SharedDeclaration{ObjectRef: ref, Shadowed: shadowed})
	}
	if !shadowed {
		return
	}
	obj := &d.Shared[i]
	obj.Lines = append(obj.Lines, s.rawLines(st)...)
	p := path{words: attrs}
	switch field := p.next(); field {
	case "static", "members":
		obj.Members = append(obj.Members, p.value()...)
	case "tag":
		obj.Tags = addTags(obj.Tags, p.value())
	case "description":
		obj.Description = p.scalar()
	case "ip-netmask", "ip-range", "fqdn":
		value := p.scalar()
		obj.Values = append(obj.Values, value)
		if e, ok := entry(field, value); ok {
			obj.AddressEntries = append(obj.AddressEntries, e)
		}
	case "protocol":
		sp := ports[ref.Name]
		value := p
		obj.Values = append(obj.Values, value.scalar())
		if !sp.read(&p) {
			badService[ref.Name] = true
		}
		ports[ref.Name] = sp
	case "dynamic", "schedule-type":
		obj.Values = append(obj.Values, p.scalar())
	}
}

// Only the winner of shared/local selection contributes to the effective
// object's source. Its shadowed counterpart has a separate declaration.
func (s *state) recordSource(st statement, ref firemon.ObjectRef) {
	if ref.Name != "" {
		s.cfg.AddSource(ref.Kind.String(), ref.Name, s.rawLines(st)...)
		return
	}
	w, _ := st.localWords()
	switch {
	case len(w) >= 2 && w[0].text == "zone":
		if len(w) > 2 && w[2].text != "network" {
			return
		}
		s.cfg.AddSource(firemon.SourceZone, w[1].text, s.rawLines(st)...)
	case len(w) >= 4 && w[0].text == "rulebase" && w[2].text == "rules":
		switch w[1].text {
		case "security":
			s.cfg.AddSource(firemon.SourceRule, w[3].text, s.rawLines(st)...)
		case "nat":
			s.cfg.AddSource(firemon.SourceNAT, w[3].text, s.rawLines(st)...)
		}
	}
}
