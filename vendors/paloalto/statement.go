package paloalto

import (
	"context"
	"fmt"
	"strings"

	"github.com/gatework/netops/v2/parse"
)

// statement is one "set" command: its words and its first and last line.
// A list "[ a b ]" becomes one word holding the members.
type statement struct {
	words []word
	first int
	last  int
}

// word is a scalar or a bracketed list.
type word struct {
	text  string
	list  []string
	isSet bool // true for "[ ... ]" lists
}

// values returns the scalar as a one-element list, or the list members.
func (w word) values() []string {
	if w.isSet {
		return w.list
	}
	return []string{w.text}
}

// statements extracts the set commands of content. A quoted value may
// continue over following lines (certificates and descriptions); those
// lines belong to the statement. Other lines are returned as strays.
func statements(ctx context.Context, content *parse.Content) (out []statement, strays []parse.Line, err error) {
	lines := content.Lines()
	for i := 0; i < len(lines); i++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		text := lines[i].Text
		if !strings.HasPrefix(text, "set ") {
			if strings.TrimSpace(text) != "" {
				strays = append(strays, lines[i])
			}
			continue
		}
		first := lines[i].Number
		if oddQuotes(text) {
			var continued strings.Builder
			continued.WriteString(text)
			for {
				if i+1 == len(lines) {
					return nil, nil, fmt.Errorf("paloalto: unterminated quoted value on line %d", first)
				}
				if err := ctx.Err(); err != nil {
					return nil, nil, err
				}
				i++
				continued.WriteByte('\n')
				continued.WriteString(lines[i].Text)
				if oddQuotes(lines[i].Text) {
					break
				}
			}
			text = continued.String()
		}
		words, ok := splitWords(strings.TrimPrefix(text, "set "))
		if !ok {
			return nil, nil, fmt.Errorf("paloalto: malformed list or quoted value on line %d", first)
		}
		out = append(out, statement{words: words, first: first, last: lines[i].Number})
	}
	return out, strays, nil
}

// Both statement boundaries and token boundaries must ignore escaped quotes.
// A pair of backslashes leaves the following quote unescaped.
func nextQuote(text string) int {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func oddQuotes(text string) bool {
	odd := false
	for {
		i := nextQuote(text)
		if i < 0 {
			return odd
		}
		odd = !odd
		text = text[i+1:]
	}
}

var unescapeQuoted = strings.NewReplacer(`\\`, `\`, `\"`, `"`)

// splitWords recognizes brackets only outside quotes. An unterminated
// list might omit selectors, so it must not be read as a shorter list.
func splitWords(text string) ([]word, bool) {
	var out []word
	var list *word
	for {
		text = strings.TrimLeft(text, " \t\n\r")
		if text == "" {
			return out, list == nil
		}
		var tok string
		quoted := text[0] == '"'
		if quoted {
			end := nextQuote(text[1:])
			if end < 0 {
				return nil, false
			}
			tok, text = unescapeQuoted.Replace(text[1:1+end]), text[end+2:]
		} else {
			end := strings.IndexAny(text, " \t\n\r")
			if end < 0 {
				end = len(text)
			}
			tok, text = text[:end], text[end:]
		}
		switch {
		case !quoted && tok == "[":
			if list != nil {
				return nil, false
			}
			list = &word{isSet: true}
		case !quoted && tok == "]":
			if list == nil {
				return nil, false
			}
			out = append(out, *list)
			list = nil
		case list != nil:
			list.list = append(list.list, tok)
		default:
			out = append(out, word{text: tok})
		}
	}
}

// path is a read cursor over a statement's words.
type path struct {
	words []word
	pos   int
}

// next returns the next scalar word, or "" at the end.
func (p *path) next() string {
	if p.pos >= len(p.words) {
		return ""
	}
	p.pos++
	return p.words[p.pos-1].text
}

// value returns the remaining words flattened into one list.
func (p *path) value() []string {
	var out []string
	for _, w := range p.words[p.pos:] {
		out = append(out, w.values()...)
	}
	p.pos = len(p.words)
	return out
}

// scalar returns the remaining words joined by spaces.
func (p *path) scalar() string { return strings.Join(p.value(), " ") }

// done reports whether every word was consumed.
func (p *path) done() bool { return p.pos >= len(p.words) }

// virtualSystem identifies local policy and object statements. Unqualified
// local paths belong to the default vsys; network and shared paths are global.
func (st statement) virtualSystem() string {
	if len(st.words) < 2 {
		return ""
	}
	switch st.words[0].text {
	case "vsys":
		return st.words[1].text
	case "rulebase", "zone", "address", "address-group", "service", "service-group", "schedule", "external-list", "region",
		"application-group", "application-filter":
		return "vsys1"
	default:
		return ""
	}
}
