package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gatework/firemon/internal/cli"
)

func TestMigrationRequiresReviewForMissingHAAndDefault(t *testing.T) {
	t.Parallel()
	const config = `set deviceconfig system hostname edge
set deviceconfig high-availability enabled yes
set address server ip-netmask 192.0.2.10/32
`
	path := filepath.Join(t.TempDir(), "edge.conf")
	if err := os.WriteFile(path, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "migrate", fixtureDeviceConfig, path, "--vendor", "paloalto", "--to", "hillstone", "--json")
	if code != cli.ExitUndecided || diag != "" {
		t.Fatalf("exit %d, want %d; stderr %q; report %s", code, cli.ExitUndecided, diag, out)
	}
	var report struct {
		NeedsReview bool     `json:"needs_review"`
		Readback    string   `json:"readback_fingerprint"`
		Commands    []string `json:"commands"`
		Issues      []struct {
			Code string
		} `json:"review_issues"`
	}
	if err := json.Unmarshal(resultJSON(t, "migrate", out), &report); err != nil {
		t.Fatal(err)
	}
	if !report.NeedsReview || report.Readback == "" || len(report.Commands) == 0 {
		t.Fatalf("review should retain the draft and local readback: %+v", report)
	}
	for _, want := range []string{"ha", "default_action"} {
		if !slices.ContainsFunc(report.Issues, func(issue struct{ Code string }) bool { return issue.Code == want }) {
			t.Errorf("missing %q review issue: %+v", want, report.Issues)
		}
	}
}
