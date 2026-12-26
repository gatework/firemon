package cli_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/firemon/planfile"
)

func TestServiceDependencyIncludesAncestorLines(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "batch.csv")
	const rows = `# requests
T1,198.51.100.9,172.16.0.10,28443
T2,198.51.100.8,172.16.0.20,28443
T3,198.51.100.8,172.16.0.20,28443
`
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "search", "--device-config", hillstoneConf, "--vendor", "hillstone", "--file", path, "--json")
	var got []struct {
		Lines []int `json:"depends_on_lines"`
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil || code != 3 || len(got) != 3 || len(got[0].Lines) != 0 || !slices.Equal(got[1].Lines, []int{2}) || !slices.Equal(got[2].Lines, []int{2, 3}) {
		t.Fatalf("dependencies: %d %v %+v %s", code, err, got, diag)
	}
}

func checkSegmentHandoff(t *testing.T, env map[string]string, path string) {
	t.Helper()
	code, out, diag := runEnv(t, env, "", "change", "--show", path, "--json")
	var doc struct {
		Digest  string
		Scope   string `json:"scope_digest"`
		Segment planfile.Segment
	}
	if err := json.Unmarshal(resultJSON(t, "change.show", out), &doc); err != nil || code != 0 || len(doc.Scope) != 64 || doc.Scope == doc.Digest || len(doc.Segment.Rows) != 3 {
		t.Fatalf("partial: %v %d %s", err, code, diag)
	}
	rows := doc.Segment.Rows
	if rows[0].FirstStep != 1 || rows[0].StepCount == 0 || rows[2].FirstStep != rows[0].StepCount+rows[1].StepCount+1 || len(rows[0].Verified) == 0 || len(rows[0].Pending) == 0 || !slices.Equal(rows[1].Dependencies, []int{1}) || !rows[0].Request.Valid() {
		t.Fatalf("lost order context: %+v", rows)
	}
	args := []string{"change", "--apply", doc.Digest, "--confirm", doc.Digest, "--plan-file", path}
	for _, extra := range [][]string{nil, {"--confirm-scope", doc.Digest}} {
		code, _, diag := runEnv(t, env, "", slices.Concat(args, extra)...)
		if code != 2 || !strings.Contains(diag, "--confirm-scope") {
			t.Fatalf("missing or wrong confirmation: %d %s", code, diag)
		}
	}
}

func TestOfflineDNSRequiresPhysicalBinding(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	conf := filepath.Join(dir, "edge.conf")
	const raw = `set zone trust network layer3 ethernet1/2
set zone dmz network layer3 ethernet1/1
set network interface ethernet ethernet1/2 layer3 ip 10.0.0.1/24
set network interface ethernet ethernet1/1 layer3 ip 172.16.0.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set address backend fqdn api.example.test
set rulebase security rules block destination backend
set rulebase security rules block action deny
set rulebase security rules permit action allow
`
	if err := os.WriteFile(conf, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"search", "--device-config", conf, "--vendor", "paloalto", "--host", "192.0.2.2", "--src", "10.0.0.10", "--dst", "172.16.0.10", "--service", "443", "--no-design", "--strict", "--json"}
	code, out, diag := run(t, "", args...)
	var got struct {
		Verdict   string
		Firewalls []struct {
			Member struct{ Evidence struct{ Fingerprint string } } `json:"evaluated_member"`
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil || code != cli.ExitUndecided || len(got.Firewalls) != 1 || got.Verdict != "indeterminate" {
		t.Fatalf("default %v %d %s", err, code, diag)
	}
	fp := got.Firewalls[0].Member.Evidence.Fingerprint
	if code, _, _ := run(t, "", append(args, "--device-dns")...); code != 2 {
		t.Fatalf("device probe without live: %d", code)
	}
	path := filepath.Join(dir, "dns.json")
	const input = `{"members":[{"management_ip":"192.0.2.2","virtual_system":"","fingerprint":"%s","records":[{"name":"api.example.test","addresses":["172.16.0.10"],"observed_at":"2026-11-17T09:00:00Z","expires_at":"2026-11-17T11:00:00Z"}]}]}`
	for _, tc := range []struct{ from, to, want string }{
		{"", "", "denied"}, {"11:00:00", "10:00:00", "indeterminate"}, {"192.0.2.2", "192.0.2.3", ""}, {"172.16.0.10", "0.0.0.0", ""}, {fp, strings.Repeat("1", 64), ""}, {`"virtual_system":""`, `"virtual_system":"vsys2"`, ""}, {"members", "unknown", ""},
	} {
		data := strings.ReplaceAll(fmt.Sprintf(input, fp), tc.from, tc.to)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		code, out, diag = run(t, "", append(args, "--device-dns-file", path)...)
		if tc.want == "" {
			if code != 2 {
				t.Errorf("invalid %s accepted: %d", tc.from, code)
			}
			continue
		}
		if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil || got.Verdict != tc.want {
			t.Errorf("want %s got %s exit %d %s", tc.want, got.Verdict, code, diag)
		}
	}
}

func TestBatchDoesNotOpenPendingApplication(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	conf := filepath.Join(dir, "edge.conf")
	raw, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"from dmz", "to trust", "application unknown-test-app", "service any", "action allow"} {
		raw = append(raw, []byte("\nset rulebase security rules unused "+field+"\n")...)
	}
	if err := os.WriteFile(conf, raw, 0600); err != nil {
		t.Fatal(err)
	}
	csv := filepath.Join(dir, "tickets.csv")
	const rows = `T1,10.0.0.8,203.0.113.208,udp/53,,,,,unknown-test-app
T2,10.0.0.8,203.0.113.208,udp/53
T3,10.0.0.9,203.0.113.208,udp/53
`
	if err := os.WriteFile(csv, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, diag := run(t, "", "search", "--device-config", conf, "--vendor", "paloalto", "--host", "192.0.2.8", "--file", csv, "--plan-out", filepath.Join(dir, "plans"), "--json")
	var got []struct {
		Report struct {
			Review    bool `json:"needs_review"`
			Firewalls []struct{ Artifact string }
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &got); err != nil || code != 4 || len(got) != 3 || !got[0].Report.Review || !got[1].Report.Review || got[2].Report.Review || strings.Contains(out, "rules T2 application any") {
		t.Fatalf("pending overlap %d %+v %v %s", code, got, err, diag)
	}
	path := got[2].Report.Firewalls[0].Artifact
	code, shown, diag := run(t, "", "change", "--show", path)
	if code != 0 || strings.Contains(shown, "rules T2 ") || !strings.Contains(shown, "rules T3 ") {
		t.Fatalf("incorrect surviving script: %d %s %s", code, shown, diag)
	}
}
