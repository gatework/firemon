package oracle_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

var errPANReplay = errors.New("unsupported or unapplied PAN-OS command")

// panApply simulates the set, delete and move operations emitted by the
// renderers. The device transaction wrapper is checked separately.
func panApply(text string, cmds []string) (string, error) {
	lines, err := panLines(text)
	if err != nil {
		return "", err
	}
	for _, c := range cmds {
		f, ok := panFields(c)
		switch {
		case !ok || len(f) < 3 || strings.ContainsAny(c, "\r\n\x00"):
			return "", errPANReplay
		case f[0] == "set" && panSetSupported(f):
			lines = append(lines, strings.Join(f, " "))
		case f[0] == "delete":
			lines, err = panDelete(lines, f[1:])
		case len(f) == 7 && f[0] == "move" && f[1] == "rulebase" && f[3] == "rules" && f[5] == "before":
			prefix := "set rulebase " + f[2] + " rules "
			lines, err = panMove(lines, prefix+f[4]+" ", prefix+f[6]+" ")
		default:
			return "", errPANReplay
		}
		if err != nil {
			return "", err
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// Restrict the simulator to renderer output. In particular, a scoped or
// shared write cannot be interpreted as a change to the default view.
func panSetSupported(f []string) bool {
	switch f[1] {
	case "address", "address-group", "service", "service-group", "schedule", "zone":
		return len(f) >= 5
	case "network":
		return len(f) >= 4 && (f[2] == "interface" || f[2] == "virtual-router")
	case "rulebase":
		return len(f) >= 6 && f[3] == "rules" && slices.Contains([]string{"security", "nat", "pbf"}, f[2])
	}
	return false
}

// Keep quoted multiline values in their owning statements. A description
// containing a command-like line must never supply a move or removal target.
func panLines(text string) ([]string, error) {
	var out []string
	var row strings.Builder
	quoted := false
	for line := range strings.SplitSeq(strings.TrimRight(text, "\n"), "\n") {
		if row.Len() == 0 && !strings.HasPrefix(line, "set ") {
			if line != "" {
				out = append(out, line)
			}
			continue
		}
		if row.Len() != 0 {
			row.WriteByte('\n')
		}
		row.WriteString(strings.TrimSuffix(line, "\r"))
		// Scan each continuation once, even for long certificate blocks.
		for i := 0; i < len(line); i++ {
			switch line[i] {
			case '\\':
				i++
			case '"':
				quoted = !quoted
			}
		}
		if quoted {
			continue
		}
		fields, ok := panFields(row.String())
		if !ok {
			return nil, errPANReplay
		}
		if len(fields) > 2 && fields[1] == "vsys" && fields[2] == "vsys1" {
			fields = slices.Delete(fields, 1, 3)
		}
		out = append(out, strings.Join(fields, " "))
		row.Reset()
	}
	if row.Len() != 0 {
		return nil, errPANReplay
	}
	return out, nil
}

// panDelete accepts a complete object or rule, or a specific set of members
// of a rule field. Every requested target must exist at this step.
func panDelete(lines, path []string) ([]string, error) {
	switch {
	case len(path) == 2 && slices.Contains([]string{"address", "service", "address-group", "service-group", "schedule"}, path[0]):
	case len(path) >= 4 && path[0] == "rulebase" && path[2] == "rules":
		if len(path) > 4 {
			return panDeleteMembers(lines, path)
		}
	default:
		return nil, errPANReplay
	}
	prefix := "set " + strings.Join(path, " ")
	before := len(lines)
	lines = slices.DeleteFunc(lines, func(line string) bool { return line == prefix || strings.HasPrefix(line, prefix+" ") })
	if len(lines) == before {
		return nil, errPANReplay
	}
	return lines, nil
}

func panDeleteMembers(lines, path []string) ([]string, error) {
	if len(path) < 6 || !slices.Contains([]string{"source", "destination", "service"}, path[4]) {
		return nil, errPANReplay
	}
	prefix := "set " + strings.Join(path[:5], " ") + " "
	members := path[5:]
	if members[0] == "[" {
		members = members[1 : len(members)-1]
	} else if len(members) != 1 {
		return nil, errPANReplay
	}
	if len(members) == 0 {
		return nil, errPANReplay
	}
	removed := map[string]bool{}
	out := lines[:0]
	for _, l := range lines {
		rest, ok := strings.CutPrefix(l, prefix)
		if !ok {
			out = append(out, l)
			continue
		}
		words, valid := panFields(rest)
		if !valid {
			return nil, errPANReplay
		}
		kept := slices.DeleteFunc(words, func(s string) bool {
			if slices.Contains(members, s) {
				removed[s] = true
				return true
			}
			return s == "[" || s == "]"
		})
		if len(kept) > 0 {
			out = append(out, prefix+"[ "+strings.Join(kept, " ")+" ]")
		}
	}
	if len(removed) != len(members) {
		return nil, errPANReplay
	}
	return out, nil
}

func panMove(lines []string, move, before string) ([]string, error) {
	var moved, rest []string
	for _, l := range lines {
		if strings.HasPrefix(l, move) {
			moved = append(moved, l)
		} else {
			rest = append(rest, l)
		}
	}
	i := slices.IndexFunc(rest, func(l string) bool { return strings.HasPrefix(l, before) })
	if i < 0 || len(moved) == 0 {
		return nil, errPANReplay
	}
	return slices.Concat(rest[:i], moved, rest[i:]), nil
}

// panFields keeps quoted strings intact, including escaped quotes. Simple
// quoted names denote the same path as the renderer's unquoted names.
func panFields(s string) ([]string, bool) {
	var out []string
	list := false
	for {
		s = strings.TrimLeft(s, " \t\n\r")
		if s == "" {
			return out, !list
		}
		var token string
		if s[0] == '"' {
			i := 1
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(s) {
				return nil, false
			}
			token, s = s[:i+1], s[i+1:]
			if i > 1 && !strings.ContainsAny(token[1:i], " \t\r\n[]\\") {
				token = token[1:i]
			}
		} else {
			i := strings.IndexAny(s, " \t\n\r")
			if i < 0 {
				i = len(s)
			}
			token, s = s[:i], s[i:]
			if token == "[" || token == "]" {
				if list == (token == "[") {
					return nil, false
				}
				list = !list
			}
		}
		out = append(out, token)
	}
}

func TestPanApply(t *testing.T) {
	t.Parallel()
	text := `set address a ip-netmask 10.0.0.1
set rulebase security rules "r1" source [ a b c ]
set rulebase security rules r1 action allow
set rulebase security rules r2 action deny
`
	got, err := panApply(text, []string{
		"delete rulebase security rules r1 source [ b ]",
		"move rulebase security rules r2 before r1",
		"delete address a",
		"set address a ip-netmask 10.0.0.2",
	})
	want := `set rulebase security rules r2 action deny
set rulebase security rules r1 source [ a c ]
set rulebase security rules r1 action allow
set address a ip-netmask 10.0.0.2
`
	if err != nil || got != want {
		t.Fatalf("got %q %v, want %q", got, err, want)
	}
}

func TestPanApplyRejectsUnappliedOperations(t *testing.T) {
	t.Parallel()
	const base = `set rulebase security rules r1 source [ a b ]
set rulebase security rules r1 description "first
set rulebase security rules hidden action allow
last"
`
	for _, tc := range []struct{ name, command string }{
		{"unsupported", "unhandled operation here"},
		{"unknown tree", "set unknown attribute value"},
		{"missing target", "delete address absent"},
		{"bare object", "set address new"},
		{"wrong scope", "set shared address new ip-netmask 192.0.2.3/32"},
		{"partial list", "delete rulebase security rules r1 source [ a missing ]"},
		{"broken list", "delete rulebase security rules r1 source [ a"},
		{"broken quote", `delete address "unclosed`},
		{"missing pivot", "move rulebase security rules r1 before unknown"},
		{"quoted pseudo-rule", "move rulebase security rules hidden before r1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got, err := panApply(base, []string{tc.command}); err == nil || got != "" {
				t.Fatal("unsupported command replayed")
			}
		})
	}
}
