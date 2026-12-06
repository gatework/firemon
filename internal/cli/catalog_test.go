package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gatework/firemon/catalog"
	"github.com/gatework/firemon/internal/cli"
)

func TestCatalogCommandScopedNestedMembers(t *testing.T) {
	t.Parallel()
	const raw = `set shared service admin protocol tcp port 22
set shared service-group common members admin
set vsys blue service admin protocol tcp port 2222
set vsys blue service-group local members admin
set vsys blue service-group team members local
set vsys red service-group team members common
set vsys red rulebase security rules allow service team
set vsys red rulebase security rules allow action allow
`
	path := filepath.Join(t.TempDir(), "multi.conf")
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"config", "--objects", "--vendor", "paloalto", "--device-config", path, "--name", "team", "--kind", "service-group", "-v", "--json"}
	for _, tc := range []struct {
		port, vsys string
		scope      catalog.Scope
	}{{"22", "red", catalog.ScopeShared}, {"2222", "blue", catalog.ScopeLocal}, {"443", "", ""}} {
		code, out, diag := run(t, "", append(slices.Clone(args), "--service", tc.port)...)
		var doc struct {
			Schema string
			Result struct {
				catalog.Page
				GroupMembers []catalog.Expansion `json:"group_members"`
				ReferencedBy []catalog.Reference `json:"referenced_by"`
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != cli.ExitOK || doc.Schema != "firemon.objects.v2" {
			t.Fatalf("%s: %d %s %s", tc.port, code, out, diag)
		}
		got := doc.Result
		if tc.vsys == "" {
			if got.Objects == nil || got.Total != 0 {
				t.Fatalf("empty page: %+v", got)
			}
			continue
		}
		if got.Total != 1 || got.Objects[0].ID.VirtualSystem != tc.vsys || len(got.Objects[0].Source.Lines) != 1 ||
			len(got.GroupMembers) != 1 || len(got.GroupMembers[0].Members) != 1 || got.GroupMembers[0].Members[0].Name != "admin" ||
			got.GroupMembers[0].Members[0].Scope != tc.scope {
			t.Fatalf("%s: %+v", tc.port, got)
		}
		if tc.vsys == "red" && (len(got.ReferencedBy) != 1 || got.ReferencedBy[0].From.Name != "allow") {
			t.Fatalf("policy reference: %+v", got.ReferencedBy)
		}
	}
}
