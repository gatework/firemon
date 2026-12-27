package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/term"
)

func TestReplayHealthEvidence(t *testing.T) {
	t.Parallel()
	var a assessment
	if err := json.Unmarshal([]byte(`{
		"summary":{"physical_members":1,"evaluated_targets":1,"rules":1},
		"devices":[{"counts":{"rules":1,"incomplete_reason":"incomplete_configuration"},"score":null,"score_reason":"incomplete_configuration"}],
		"coverage_gaps":[{"reason":"incomplete_configuration","detail":"partial"}]
	}`), &a); err != nil {
		t.Fatal(err)
	}
	if !a.valid(term.ExitUndecided, 1) || a.valid(0, 1) || a.valid(term.ExitUndecided, 2) {
		t.Fatal("incomplete evidence must explain a review result for the exact source")
	}
	a.Devices[0].ScoreReason = ""
	if a.valid(term.ExitUndecided, 1) {
		t.Fatal("accepted unexplained missing score")
	}
}

func TestReplayMigrationReview(t *testing.T) {
	t.Parallel()
	var d migrationDraft
	if err := json.Unmarshal([]byte(`{
		"review_issues":[{"code":"inspection","reason":"unsupported","source":"rule"}],
		"needs_review":true,
		"readback_fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	}`), &d); err != nil {
		t.Fatal(err)
	}
	if !d.valid(term.ExitUndecided) || d.valid(0) {
		t.Fatal("review issues alone must require review")
	}
	summary := "源设备 lab\n结论：需人工复核\n禁用的拒绝策略：0 条\n需人工恢复的 NAT：0 条\n"
	if d.matchesSummary([]byte(summary)) || !d.matchesSummary([]byte(summary+"需复核的配置项：1 条\n")) {
		t.Fatal("named review counts must agree between JSON and text")
	}
	*d.NeedsReview = false
	if d.valid(term.ExitUndecided) || d.valid(0) {
		t.Fatal("accepted contradictory review flag")
	}
}

func TestReplayCleanupEvidence(t *testing.T) {
	t.Parallel()
	const unverified = `"baseline":"fp","plan":{"kind":"cleanup","baseline":"fp","status":"indeterminate","verified":false}`
	for _, tc := range []struct {
		name, row string
		code      int
		want      string
	}{
		{"reason", `"baseline":"fp","review_reason":"partial"`, term.ExitUndecided, ""},
		{"gap", `"review_reason":"missing","coverage_gap":{"reason":"missing"}`, term.ExitUndecided, ""},
		{"unverified", unverified, term.ExitUndecided, ""},
		{"unexpected success", unverified, 0, "cleanup_status"},
		{"unproved script", unverified + `,"script":{"commands":["change"]}`, term.ExitUndecided, "cleanup_proof"},
		{"unreported file", unverified, term.ExitUndecided, "unexpected_cleanup_files"},
		{"verified missing rollback", `"baseline":"fp","plan":{"kind":"cleanup","baseline":"fp","status":"change","verified":true},"script":{"commands":["change"]}`, 0, "cleanup_pair"},
		{"missing plan", `"baseline":"fp"`, 0, "cleanup_proof"},
		{"no change", `"baseline":"fp","plan":{"kind":"cleanup","baseline":"fp","status":"no-change","verified":true}`, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if tc.want == "unexpected_cleanup_files" {
				if err := os.WriteFile(filepath.Join(dir, "cleanup.txt"), []byte("change"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var reports []cleanupReport
			if err := json.Unmarshal([]byte("[{"+tc.row+"}]"), &reports); err != nil {
				t.Fatal(err)
			}
			if got := checkCleanup(dir, "fp", reports, tc.code); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
