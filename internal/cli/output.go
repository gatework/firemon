package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/term"

	"github.com/gatework/firemon"
)

func writeJSON(cmd *cobra.Command, v any) error {
	return writeResult(cmd, v, nil)
}

func writeResult(cmd *cobra.Command, v, freshness any) error {
	if action := changeAction(cmd); action != "" {
		return ncli.WriteResult(cmd.OutOrStdout(), "firemon.change."+action+".v1", v, freshness)
	}
	return ncli.WriteCommandResult(cmd, v, freshness)
}

// printer accumulates text output and reports the first write error.
type printer struct {
	w   io.Writer
	err error
}

func (p *printer) f(format string, args ...any) {
	if p.err == nil {
		_, p.err = fmt.Fprintf(p.w, format, args...)
	}
}

// commandBlock nests native text under its caption, retaining vendor whitespace.
func (p *printer) commandBlock(indent, title string, lines []string) {
	p.f("\n%s%s\n\n", indent, title)
	p.commandLines(indent+"  ", lines)
}

func (p *printer) commandLines(indent string, lines []string) {
	for _, line := range lines {
		if line == "" {
			p.f("\n")
		} else {
			p.f("%s%s\n", indent, line)
		}
	}
}

// table writes rows under a tab-separated header, columns aligned by
// display width so that Chinese text lines up.
func (p *printer) table(header string, rows [][]string) {
	if p.err != nil || len(rows) == 0 {
		return
	}
	table := term.NewTable(strings.Split(header, "\t")...)
	for _, row := range rows {
		table.Add(row...)
	}
	_, p.err = table.Render(p.w, 0)
}

func ruleLabel(r *firemon.Rule) string {
	if r == nil {
		return "(default)"
	}
	if name := r.Spec().Name; name != "" && name != r.ID() {
		return r.ID() + " " + name
	}
	return r.ID()
}
