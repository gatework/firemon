package paloalto

import (
	"maps"
	"slices"
	"strings"

	"github.com/gatework/firemon"
)

// Each policy view inherits shared groups unless a local declaration of
// the same name shadows them. Statement order cannot affect the winner.
type applicationGroups struct {
	shared, local map[string][]string
	declarations  []statement
}

func (g *applicationGroups) read(st statement) bool {
	words, shared := st.localWords()
	if len(words) < 2 {
		return false
	}
	p := path{words: words}
	kind := p.next()
	if kind != "application-group" && kind != "application-filter" {
		return false
	}
	g.declarations = append(g.declarations, st)
	if g.local == nil {
		g.shared, g.local = make(map[string][]string), make(map[string][]string)
	}
	groups := g.local
	if shared {
		groups = g.shared
	}
	name := strings.ToLower(p.next())
	field := p.next()
	// A nil member list denotes unavailable membership, including dynamic
	// filters. Tags and descriptions do not establish or change membership.
	if _, ok := groups[name]; !ok || kind == "application-filter" {
		groups[name] = nil
	}
	if kind == "application-group" && field == "members" {
		for _, member := range p.value() {
			groups[name] = append(groups[name], strings.ToLower(member))
		}
	}
	return true
}

func (g *applicationGroups) effective(s *state) map[string][]string {
	for _, st := range g.declarations {
		words, shared := st.localWords()
		name := strings.ToLower(words[1].text)
		if _, overridden := g.local[name]; shared && overridden {
			continue
		}
		s.cfg.AddSource(firemon.SourceApplicationGroup, name, s.rawLines(st)...)
	}
	maps.Copy(g.shared, g.local)
	for name, members := range g.shared {
		slices.Sort(members)
		g.shared[name] = slices.Compact(members)
	}
	return g.shared
}
