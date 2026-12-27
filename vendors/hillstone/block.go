package hillstone

import (
	"context"
	"strings"

	"github.com/gatework/netops/v2/parse"
)

// block is one top-level StoneOS block: its head line and body lines. A
// single-line statement is a block without body.
type block struct {
	head   parse.Line
	body   []parse.Line
	exit   string // closing line as recorded, empty for a statement or an unfinished block
	policy *block // enclosing policy for a nested security rule
}

func (b *block) lastLine() int {
	last := b.head.Number + len(b.body)
	if b.exit != "" {
		last++
	}
	return last
}

// sourceLines includes the enclosing policy's zone context for a nested rule.
func (b *block) sourceLines() []string {
	lines := make([]string, 0, len(b.body)+4)
	if b.policy != nil {
		lines = append(lines, b.policy.head.Text)
	}
	lines = append(lines, b.head.Text)
	for _, l := range b.body {
		lines = append(lines, l.Text)
	}
	if b.exit != "" {
		lines = append(lines, b.exit)
	}
	if b.policy != nil && b.policy.exit != "" {
		lines = append(lines, b.policy.exit)
	}
	return lines
}

// keyword returns the first word of the head.
func (b *block) keyword() string {
	k, _ := blockHead(b.head.Text)
	return k
}

func blockHead(head string) (string, string) {
	if i := strings.IndexAny(head, " \t"); i >= 0 {
		return head[:i], strings.TrimLeft(head[i+1:], " \t")
	}
	return head, ""
}

// segment splits content into top-level blocks.
//
// Current StoneOS output indents block bodies: a head at column zero opens a
// block when the next line is indented or "exit", and the block runs to the
// next "exit" at column zero; lines at column zero inside it are
// continuations of wrapped strings. Older output does not indent bodies, so
// the heads of policy-relevant blocks always open a block, which then runs
// to the first "exit" that does not close a nested rule.
func segment(ctx context.Context, content *parse.Content) ([]block, error) {
	lines := content.Lines()
	var out []block
	for i := 0; i < len(lines); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		head := lines[i]
		if isBlank(head.Text) || isIndented(head.Text) || topExit(head) {
			continue
		}
		b := block{head: head}
		next := i + 1
		switch {
		case next < len(lines) && (isIndented(lines[next].Text) || topExit(lines[next])):
			i = b.collect(lines, next, topExit)
		case next < len(lines) && opensBlock(head.Text, lines[next].Text):
			depth := 0
			policy := b.keyword() == "policy" || b.keyword() == "policy-global"
			i = b.collect(lines, next, func(l parse.Line) bool {
				t := strings.TrimSpace(l.Text)
				switch {
				case policy && (strings.HasPrefix(t, "rule ") || strings.HasPrefix(t, "rule\t")):
					depth++
				case t == "exit" && depth > 0:
					depth--
				case t == "exit":
					return true
				}
				return false
			})
		}
		out = append(out, b)
	}
	return out, nil
}

// collect appends lines from start until end reports the closing line and
// returns the index of that line (or of the last line).
func (b *block) collect(lines []parse.Line, start int, end func(parse.Line) bool) int {
	j := start
	for ; j < len(lines); j++ {
		if end(lines[j]) {
			b.exit = lines[j].Text
			break
		}
	}
	b.body = lines[start:j]
	return min(j, len(lines)-1)
}

func topExit(l parse.Line) bool { return strings.TrimRight(l.Text, " \t") == "exit" }

// opensBlock recognizes legacy blocks whose bodies are not indented.
func opensBlock(head, next string) bool {
	k, rest := blockHead(head)
	switch k {
	case "address", "service", "servgroup", "schedule", "zone", "interface", "rule", "policy":
		return true
	case "policy-global":
		// A bare policy-global can also appear as a standalone command.
		w := newWords(next)
		return strings.TrimSpace(rest) == "" && w.next() == "rule" && w.next() == "id"
	case "ip":
		return strings.HasPrefix(rest, "vrouter ")
	default:
		return false
	}
}

func isIndented(s string) bool { return strings.HasPrefix(s, " ") || strings.HasPrefix(s, "\t") }

func isBlank(s string) bool { return strings.TrimSpace(s) == "" }
