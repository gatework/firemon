package cli_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"strings"
	"testing"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/firemon/internal/cli"
)

func TestSnapshotRefreshDoesNotReplaceConcurrentCollection(t *testing.T) {
	t.Parallel()
	dir := firewallFiles(t, "edge", paloaltoConf)
	file := filepath.Join(dir, "edge-192.0.2.1.txt")
	at := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	if err := os.Chtimes(file, at, at); err != nil {
		t.Fatal(err)
	}
	env, baseline := importFirewallDir(t, dir)
	parse := func(source ...string) string {
		t.Helper()
		code, out, diag := runEnv(t, env, "", append([]string{"parse", "--select", "id=edge", "--json"}, source...)...)
		var summary struct{ Fingerprint string }
		if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "parse", out), &summary) != nil || len(summary.Fingerprint) != 64 {
			t.Fatalf("%v: %d %s%s", source, code, out, diag)
		}
		return summary.Fingerprint
	}
	first := parse("--snapshot", baseline)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, append(raw, []byte("\nset address independently-added ip-netmask 192.0.2.14\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Hour)
	if err := os.Chtimes(file, at, at); err != nil {
		t.Fatal(err)
	}
	latest := importSnapshot(t, env, observedBackup(t, dir, at))
	second := parse("--snapshot", latest)
	if latest == baseline || first == second || parse("--offline") != second {
		t.Fatal("the later collection did not establish an independent baseline")
	}
	code, out, diag := runEnv(t, env, "", "collect", "--snapshot", baseline)
	if code != cli.ExitUsage || out != "" || parse("--snapshot", baseline) != first || parse("--offline") != second {
		t.Fatalf("earlier fixed evidence displaced the independent collection: %d %s%s", code, out, diag)
	}
}

func TestApplyPreviewShowsTargetAndTransactionBeforeWriting(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ vendor, config string }{{"paloalto", paloaltoConf}, {"hillstone", hillstoneConf}} {
		t.Run(tc.vendor, func(t *testing.T) {
			t.Parallel()
			env, id := importFirewallFiles(t, "edge", tc.config)
			journal := t.TempDir()
			call := func(args ...string) (int, string, string) {
				t.Helper()
				return runEnv(t, env, "", append(append([]string{"change"}, args...), "--journal", journal)...)
			}
			type review struct {
				Target         device.Device
				Digest, Vendor string
				Script         change.Script
			}
			code, out, diag := call("--plan", "--snapshot", id, "--select", "id=edge", "--src", "10.0.5.1", "--dst", "172.16.0.40", "--service", "tcp/8443", "--json")
			var plan, shown review
			if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "change.plan", out), &plan) != nil || len(plan.Digest) != 64 ||
				plan.Target.ID != "edge" || plan.Target.Mgmt.String() != "192.0.2.1" || plan.Vendor != tc.vendor || len(plan.Script.Commands) < 2 || len(plan.Script.Rollback) == 0 {
				t.Fatalf("plan: %d %s%s", code, out, diag)
			}
			code, out, diag = call("--show", plan.Digest, "--json")
			if code != cli.ExitOK || json.Unmarshal(resultJSON(t, "change.show", out), &shown) != nil || shown.Target.Label() != "edge(192.0.2.1)" || shown.Digest != plan.Digest ||
				!slices.Equal(shown.Script.Commands, plan.Script.Commands) || !slices.Equal(shown.Script.Rollback, plan.Script.Rollback) {
				t.Fatalf("structured preview: %d %s%s", code, out, diag)
			}
			code, out, diag = call("--show", plan.Digest)
			if code != cli.ExitOK || !strings.Contains(out, "edge(192.0.2.1)") || !strings.Contains(out, plan.Digest) {
				t.Fatalf("target preview: %d %s%s", code, out, diag)
			}
			for _, commands := range [][]change.Command{plan.Script.Commands, plan.Script.Rollback} {
				var lines []string
				for _, c := range commands {
					lines = append(lines, c.Display())
				}
				if strings.Count(out, "\n"+strings.Join(lines, "\n")+"\n") != 1 || (lines[len(lines)-1] == "commit") != (tc.vendor == "paloalto") {
					t.Fatalf("device transaction missing or changed: %v\n%s", lines, out)
				}
			}
			if _, err := os.Stat(filepath.Join(journal, "attempts")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("offline preview created an execution: %v", err)
			}
		})
	}
}

func TestChangeRejectsUnknownApplicationBeforeDesign(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "edge", paloaltoConf)
	root := t.TempDir()
	code, out, diag := runEnv(t, env, "", "change", "--plan", "--journal", root, "--snapshot", id, "--select", "edge", "--src", "192.0.2.1", "--dst", "192.0.2.20", "--service", "app:unknown-app")
	files, err := os.ReadDir(root)
	if code != cli.ExitUsage || !strings.Contains(diag, "app:unknown-app") || len(files) != 0 || err != nil {
		t.Fatalf("invalid application: %d %s%s, ledger %v, %v", code, out, diag, files, err)
	}
}

func TestAllowedRequestExportsObservationOnlyOrder(t *testing.T) {
	t.Parallel()
	env, id := importFirewallFiles(t, "edge", hillstoneConf)
	for _, batch := range []bool{false, true} {
		dir := filepath.Join(t.TempDir(), "review")
		args := []string{"search", "--snapshot", id, "--plan-out", dir, "--json"}
		if batch {
			path := filepath.Join(t.TempDir(), "requests.csv")
			if err := os.WriteFile(path, []byte("T1,198.51.100.9,172.16.0.10,443\nT2,198.51.100.9,172.16.0.10,443\n"), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--file", path)
		} else {
			args = append(args, "--src", "198.51.100.9", "--dst", "172.16.0.10", "--service", "443")
		}
		code, out, diag := runEnv(t, env, "", args...)
		files, err := os.ReadDir(dir)
		if err != nil || code != 0 || len(files) != 1 || !strings.HasSuffix(files[0].Name(), ".order") || !strings.Contains(out, files[0].Name()) {
			t.Fatalf("batch %v export: code %d dir %v: %s%s", batch, code, err, diag, out)
		}
		code, _, diag = runEnv(t, env, "", "order", "verify", filepath.Join(dir, files[0].Name()), "--snapshot", id)
		if code != cli.ExitUndecided {
			t.Fatalf("old import closed observation-only order: exit %d, %s", code, diag)
		}
	}
}
