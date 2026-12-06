package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/internal/cli"
)

func TestNewPublicationChangeScopeIsTheClientPacket(t *testing.T) {
	t.Parallel()
	code, out, diag := run(t, "", "search", fixtureDeviceConfig, hillstoneConf, "--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "tcp/8080", "--nat", "dnat", "--nat-ip", "198.51.100.82", "--nat-port", "9000", "--json")
	var r struct {
		Firewalls []struct {
			ChangeScopes []access.Scope `json:"change_scopes"`
		}
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != cli.ExitNotAllowed || len(r.Firewalls) != 1 || len(r.Firewalls[0].ChangeScopes) != 1 {
		t.Fatalf("exit %d, decode %v, %s", code, err, diag)
	}
	s := r.Firewalls[0].ChangeScopes[0]
	if s.Src != "203.0.113.9" || s.Dst != "198.51.100.82" || s.Service != "tcp/9000" {
		t.Fatalf("wrong client packet %+v", s)
	}
}

func TestSoleSameEndpointIsNotAPolicyGrant(t *testing.T) {
	t.Parallel()
	args := []string{"search", fixtureDeviceConfig, hillstoneConf, "--src", "10.0.0.5", "--dst", "10.0.0.5", "--service", "tcp/8080"}
	for _, mode := range [][]string{nil, {"--no-design"}} {
		for _, format := range [][]string{nil, {"--json"}, {"--format", "markdown"}} {
			code, out, diag := run(t, "", slices.Concat(args, mode, format)...)
			if code != cli.ExitOK || strings.Contains(out, "当前配置已放通") {
				t.Fatalf("exit %d: %s %s", code, out, diag)
			}
			if slices.Contains(format, "--json") {
				var r struct {
					Disposition string
					Firewalls   []json.RawMessage
					Flows       []struct {
						InputIssue string `json:"input_issue"`
					}
					Pending []access.Scope `json:"pending_scopes"`
				}
				if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || r.Disposition != "no_change" || len(r.Firewalls) != 0 || len(r.Flows) != 1 || r.Flows[0].InputIssue != "same_endpoint" || len(r.Pending) != 0 {
					t.Fatalf("same endpoint has policy verdict: %+v %v", r, err)
				}
			} else if !strings.Contains(out, "源和目的为同一主机") || !strings.Contains(out, "10.0.0.5") {
				t.Fatalf("missing business row: %s", out)
			}
		}
	}
}

// The backend is protected by one device, while the published address
// belongs to an independent device. A backend-only proof cannot be exported.
func TestDifferentPublicAndBackendOwnersHaveNoPublicationPlan(t *testing.T) {
	t.Parallel()
	backups := firewallFiles(t, "backend", hillstoneConf, "public", paloaltoConf)
	dir := t.TempDir()
	topology := filepath.Join(dir, "topology.yml")
	if err := os.WriteFile(topology, []byte("firewalls:\n  - name: backend\n    protected:\n      - networks: [172.16.0.10/32]\n  - name: public\n    protected:\n      - networks: [198.51.100.82/32]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	env, id := importFirewallDir(t, backups, "--topology", topology)
	outdir := t.TempDir()
	code, out, diag := runEnv(t, env, "", "search", "--snapshot", id, "--topology", topology, "--src", "203.0.113.9", "--dst", "172.16.0.10", "--service", "tcp/8080", "--from-zone", "untrust", "--to-zone", "dmz", "--nat", "dnat", "--nat-ip", "198.51.100.82", "--nat-port", "9000", "--plan-out", outdir, "--json")
	var r struct {
		Pending   []access.Scope `json:"pending_scopes"`
		Firewalls []struct{ Scripts []json.RawMessage }
	}
	if err := json.Unmarshal(resultJSON(t, "search", out), &r); err != nil || code != cli.ExitUndecided || len(r.Pending) != 1 || r.Pending[0].Dst != "198.51.100.82" || r.Pending[0].Service != "tcp/9000" {
		t.Fatalf("exit %d %s %+v %v", code, diag, r, err)
	}
	for _, f := range r.Firewalls {
		if len(f.Scripts) != 0 {
			t.Fatal("generated script for mismatched participants")
		}
	}
	if files, err := os.ReadDir(outdir); err != nil || len(files) > 0 {
		t.Fatalf("unexpected export %v %v", files, err)
	}
}
