package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/firemon/internal/cli"
)

func TestPartialSearchExportsOnlyTheReviewedMember(t *testing.T) {
	t.Parallel()
	env, id, topology := fleet(t)
	for _, tc := range []struct {
		name, src string
		wantPlan  bool
	}{
		{"mixed", "10.0.5.1,172.31.0.9", true},
		{"all unlocated", "172.31.0.9", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			code, out, diag := runEnv(t, env, "", "search", "--snapshot", id, "--topology", topology,
				"--src", tc.src, "--dst", "203.0.113.208", "--service", "udp/53", "--plan-out", dir, "--json")
			var result struct {
				Firewalls []struct {
					Artifact string
					Scripts  []json.RawMessage
				}
				Disposition string
				WorkOrder   string `json:"work_order"`
			}
			if err := json.Unmarshal(resultJSON(t, "search", out), &result); code != cli.ExitUndecided ||
				err != nil || result.Disposition != "review_required" || result.WorkOrder != "" {
				t.Fatalf("exit %d, disposition %q, order %q: %v %s", code, result.Disposition, result.WorkOrder, err, diag)
			}
			files, err := os.ReadDir(dir)
			if err != nil || (len(files) == 1) != tc.wantPlan || len(files) > 1 {
				t.Fatalf("wrong partial export: %v, %v", files, err)
			}
			if tc.wantPlan && (len(result.Firewalls) != 1 || filepath.Base(result.Firewalls[0].Artifact) != files[0].Name() ||
				filepath.Ext(files[0].Name()) != ".json" || len(result.Firewalls[0].Scripts) != 1) {
				t.Fatal("the report does not identify the reviewed device script")
			}
			if tc.wantPlan {
				code, preview, diag := runEnv(t, env, "", "change", "--plan", "--snapshot", id, "--select", "id=pa1",
					"--plan-file", result.Firewalls[0].Artifact, "--journal", t.TempDir(), "--json")
				var stored struct{ Digest string }
				if err := json.Unmarshal(resultJSON(t, "change.plan", preview), &stored); code != cli.ExitOK || err != nil || stored.Digest == "" {
					t.Fatalf("replay partial plan against the frozen physical baseline: exit %d, %v %s", code, err, diag)
				}
			}
		})
	}
}
