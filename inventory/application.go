package inventory

import (
	"cmp"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
)

// applicationTarget distinguishes explicit group members on identical packet
// tuples. An inferred application is local evidence, never a handoff selector.
type applicationTarget struct{ name, member string }

func pathTarget(p *query.Path) applicationTarget {
	if p.AppInferred || p.Application == "" {
		return applicationTarget{}
	}
	t := applicationTarget{name: p.Application}
	if len(p.AppFamily) == 1 {
		t.member = p.AppFamily[0]
	}
	return t
}

func discardTarget(d query.Discard) applicationTarget {
	if d.ApplicationMember == "" {
		return applicationTarget{}
	}
	t := applicationTarget{name: d.Application}
	if d.ApplicationMember != d.Application {
		t.member = d.ApplicationMember
	}
	return t
}

func (t applicationTarget) pin(p *Part) {
	if t.name != "" {
		p.Applications = []string{t.name}
		p.ApplicationMember = t.member
	}
}

func (p Part) target() applicationTarget {
	if len(p.Applications) != 1 {
		return applicationTarget{}
	}
	return applicationTarget{name: p.Applications[0], member: p.ApplicationMember}
}

// A receiving firewall evaluates only the actual application carried by
// this hop. A group with the same name as that member is ambiguous.
func (p Part) memberConflict(fw *firemon.Firewall) bool {
	if len(p.Applications) != 1 {
		return false
	}
	_, group := fw.ApplicationGroupMembers(cmp.Or(p.ApplicationMember, p.Applications[0]))
	return group
}

func (p Part) labelResult(res *query.Result) {
	if p.ApplicationMember == "" {
		return
	}
	for i := range res.Paths {
		path := &res.Paths[i]
		path.Application = p.Applications[0]
		path.AppFamily = []string{p.ApplicationMember}
	}
	for i := range res.Discarded {
		res.Discarded[i].Application = p.Applications[0]
		res.Discarded[i].ApplicationMember = p.ApplicationMember
	}
}
