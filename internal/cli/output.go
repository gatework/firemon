package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/term"
)

// ResultSchema maps a dotted command path to its contract, including failures.
func ResultSchema(path string) string {
	id := path
	if path != "firemon" {
		id = "firemon." + path
	}
	return fmt.Sprintf("%s.v%d", id, ResultVersion(path))
}

// ResultVersion is shared by the CLI and linked operations, including aliases.
func ResultVersion(path string) int {
	if path == "patrol" || path == "review" {
		return 1
	}
	if path == "search" || path == "order.verify" || path == "change" || strings.HasPrefix(path, "change.") {
		return 5
	}
	if path == "audit" || path == "health" || path == "converge" || path == "converge.plan" {
		return 3
	}
	return 2
}

// BindResultSchema identifies the parsed action even when startup fails
// before Cobra dispatches the command.
func BindResultSchema(cmd *cobra.Command) {
	path := strings.TrimPrefix(strings.ReplaceAll(cmd.CommandPath(), " ", "."), "firemon.")
	if action := changeAction(cmd); action != "" {
		path += "." + action
	}
	ncli.SetResultSchema(cmd, ResultSchema(path))
}

func bindResultSchemas(cmd *cobra.Command) {
	BindResultSchema(cmd)
	for _, child := range cmd.Commands() {
		bindResultSchemas(child)
	}
}

func writeJSON(cmd *cobra.Command, v any) error {
	return writeResult(cmd, v, nil)
}

func writeResult(cmd *cobra.Command, v, freshness any) error {
	if action := changeAction(cmd); action != "" {
		return ncli.WriteResult(cmd.OutOrStdout(), ResultSchema("change."+action), v, freshness)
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
