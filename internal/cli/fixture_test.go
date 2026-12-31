package cli_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/term"
)

const fixtureDeviceConfig = "<fixture-config>"

func firewallEnvironment(t *testing.T, dir string) map[string]string {
	t.Helper()
	home := t.TempDir()
	profiles := filepath.Join(home, ".gatework", "environments")
	if err := os.MkdirAll(profiles, 0700); err != nil {
		t.Fatal(err)
	}
	backupDir, err := backup.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var ds []device.Device
	for _, r := range backupDir.Records() {
		body, _, _, err := backupDir.Read(t.Context(), r.Host, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		platform := "hillstone"
		if strings.HasPrefix(body, "set ") || strings.Contains(body, "\nset deviceconfig ") {
			platform = "palo_alto"
		}
		if strings.Contains(body, "sysname LAB-SW") {
			platform = "h3c_comware"
		}
		ds = append(ds, device.Device{ID: r.Name, Name: r.Name, Mgmt: r.Host, Platform: platform})
	}
	inv, err := yaml.Marshal(inventory.File{Devices: ds})
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"lab.yml": []byte("inventory: lab-devices.yml\n"), "lab-devices.yml": inv} {
		if err := os.WriteFile(filepath.Join(profiles, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return map[string]string{"HOME": home, "GATEWORK_ENVIRONMENT": "lab"}
}

func importFirewallDir(t *testing.T, dir string, flags ...string) (map[string]string, string) {
	t.Helper()
	env := firewallEnvironment(t, dir)
	return env, importSnapshot(t, env, dir, flags...)
}

func importSnapshot(t *testing.T, env map[string]string, dir string, flags ...string) string {
	t.Helper()
	code, out, diag := runEnv(t, env, "", append([]string{"cache", "import", dir, "--json"}, flags...)...)
	var doc struct{ Result struct{ Snapshot string } }
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || doc.Result.Snapshot == "" {
		t.Fatalf("import: %d %s %s", code, out, diag)
	}
	return doc.Result.Snapshot
}

func firewallFiles(t *testing.T, names ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i := 0; i < len(names); i += 2 {
		addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(i/2 + 1)})
		body, err := os.ReadFile(names[i+1])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-%s.txt", names[i], addr)), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func importFirewallFiles(t *testing.T, names ...string) (map[string]string, string) {
	t.Helper()
	return importFirewallDir(t, firewallFiles(t, names...))
}

func runConfigFixture(t *testing.T, settings map[string]string, stdin string, args []string, at int) (int, string, string) {
	t.Helper()
	if args[0] == "parse" {
		args = slices.Clone(args)
		args[at] = "--device-config"
		return runEnv(t, settings, stdin, args...)
	}
	host := "192.0.2.1"
	if i := slices.Index(args, "--host"); i >= 0 && i+1 < len(args) {
		host = args[i+1]
	}
	dir := t.TempDir()
	body, err := os.ReadFile(args[at+1])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fixture-"+host+".txt"), body, 0600); err != nil {
		t.Fatal(err)
	}
	env := firewallEnvironment(t, dir)
	maps.Copy(env, settings)
	var interpretation []string
	for _, flag := range []string{"--timezone", "--predefined-service", "--topology"} {
		if i := slices.Index(args, flag); i >= 0 && i+1 < len(args) {
			interpretation = append(interpretation, flag, args[i+1])
		}
	}
	id := importSnapshot(t, env, dir, interpretation...)
	args = slices.Replace(slices.Clone(args), at, at+2, "--snapshot", id, "--select", "fixture")
	if !slices.Contains(args, "--host") && (args[0] == "search" || args[0] == "block" || args[0] == "health") {
		args = append(args, "--host", host)
	}
	return runEnv(t, env, stdin, args...)
}

// resultJSON verifies the versioned command envelope before checking its business payload.
func resultJSON(t *testing.T, command, output string) json.RawMessage {
	t.Helper()
	var doc struct {
		Schema        string
		Operation     string
		RequestID     string `json:"request_id"`
		ResultVersion int    `json:"result_version"`
		Generated     time.Time
		Result        json.RawMessage
		Status        string
		Evidence      json.RawMessage
		Issues        []json.RawMessage
		NextActions   []json.RawMessage `json:"next_actions"`
	}
	if err := json.Unmarshal([]byte(output), &doc); err != nil || doc.Schema != term.OperationSchema || doc.Operation != "firemon."+command ||
		doc.RequestID == "" || doc.ResultVersion != expectedVersion(command) || doc.Generated.IsZero() || len(doc.Result) == 0 {
		t.Fatalf("invalid %s document: %v: %s", command, err, output)
	}
	if !slices.Contains(term.Statuses(), doc.Status) || doc.Evidence == nil || doc.Issues == nil || doc.NextActions == nil {
		t.Fatalf("incomplete operation outcome: %s", output)
	}
	return doc.Result
}

func expectedVersion(command string) int {
	if command == "patrol" || command == "review" {
		return 1
	}
	if command == "search" || command == "order.verify" || strings.HasPrefix(command, "change.") || command == "change" {
		return 5
	}
	if command == "audit" || command == "health" || command == "converge" || command == "converge.plan" {
		return 3
	}
	return 2
}

// hasField looks for a scalar in nested machine output, independent of JSON whitespace.
func hasField(t *testing.T, body, key string, want any) bool {
	t.Helper()
	var root any
	if err := json.Unmarshal([]byte(body), &root); err != nil {
		t.Fatal(err)
	}
	var match func(any) bool
	match = func(value any) bool {
		switch node := value.(type) {
		case map[string]any:
			if value, ok := node[key]; ok && value == want {
				return true
			}
			for _, child := range node {
				if match(child) {
					return true
				}
			}
		case []any:
			return slices.ContainsFunc(node, match)
		}
		return false
	}
	return match(root)
}
