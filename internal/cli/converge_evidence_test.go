package cli_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/internal/cli"
)

func TestConvergenceUsesEveryNamedHAMember(t *testing.T) {
	t.Parallel()
	store := t.TempDir()
	inventory := filepath.Join(store, "inventory.yml")
	pair := []byte("firewalls:\n  - name: primary\n    cluster: pair\n    snapshot: snapshot-a\n  - name: standby\n    cluster: pair\n    snapshot: snapshot-b\n")
	if err := os.WriteFile(inventory, pair, 0o600); err != nil {
		t.Fatal(err)
	}
	call := func(args ...string) string {
		t.Helper()
		code, out, errOut := run(t, "", append(args, "--store", store)...)
		if code != cli.ExitOK {
			t.Fatalf("exit %d: %s", code, errOut)
		}
		return out
	}
	raw, err := os.ReadFile(paloaltoConf)
	if err != nil {
		t.Fatal(err)
	}
	haConfig := filepath.Join(store, "ha.conf")
	if err := os.WriteFile(haConfig, append(raw, "\nset deviceconfig high-availability enabled yes\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	call("collect", "--config", haConfig, "--vendor", "paloalto", "--name", "snapshot-a")
	call("collect", "--config", paloaltoConf, "--vendor", "paloalto", "--name", "snapshot-b")
	importHits := func(name string) {
		t.Helper()
		path := filepath.Join(store, name+".json")
		content := `{"firewall":"` + name + `","taken":"2026-11-17T10:00:00Z","since":"2026-09-01T00:00:00Z","counters":[{"rule":"web-in","hits":0}]}`
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		call("hits", "--name", name, "--file", path)
	}
	type review struct {
		Missing    []string `json:"missing_hit_members"`
		Incomplete bool     `json:"hit_roster_incomplete"`
		Findings   []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	check := func(missing []string, incomplete, wantZero bool, source ...string) {
		t.Helper()
		var results []review
		if err := json.Unmarshal(resultJSON(t, "converge", call(append([]string{"converge", "--json"}, source...)...)), &results); err != nil || len(results) != 1 {
			t.Fatalf("reading cluster review: %v", err)
		}
		found := false
		for _, f := range results[0].Findings {
			found = found || f.ID == converge.CategoryZeroHit.String()+":web-in"
		}
		if !slices.Equal(results[0].Missing, missing) || results[0].Incomplete != incomplete || found != wantZero {
			t.Fatalf("%v: missing %v, incomplete roster %v, zero-hit finding %v", source, results[0].Missing, results[0].Incomplete, found)
		}
	}
	importHits("snapshot-a")
	check([]string{"standby"}, false, false, "--inventory", inventory)
	importHits("snapshot-b")
	check(nil, false, true, "--inventory", inventory)
	check(nil, true, false, "--snapshot-name", "snapshot-a")
	check(nil, false, true, "--snapshot-name", "snapshot-b")
	if err := os.WriteFile(inventory, []byte("firewalls:\n  - name: standby\n    role: backup\n    snapshot: snapshot-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, true, false, "--inventory", inventory)
	importHits("lab-pa1")
	check(nil, true, false, "--config", haConfig, "--hits", filepath.Join(store, "lab-pa1.json"))
	const backup = "standby-192.0.2.11"
	if err := os.WriteFile(filepath.Join(store, backup+".txt"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inventory, []byte("firewalls:\n  - name: "+backup+"\n    role: backup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	importHits(backup)
	check(nil, true, false, "--backup-dir", store, "--inventory", inventory, "--hits", filepath.Join(store, backup+".json"))

	// The same rule name now permits a different destination.
	replaced := strings.Replace(string(raw), "rules web-in destination public-web", "rules web-in destination web-01", 1)
	revised := filepath.Join(store, "revised.conf")
	if err := os.WriteFile(revised, []byte(replaced), 0o600); err != nil {
		t.Fatal(err)
	}
	call("collect", "--config", revised, "--vendor", "paloalto", "--name", "snapshot-b")
	check([]string{"snapshot-b"}, false, false, "--snapshot-name", "snapshot-b")
	old := filepath.Join(store, "snapshot-b.json")
	if code, _, _ := run(t, "", "hits", "--store", store, "--name", "snapshot-b", "--file", old); code == cli.ExitOK {
		t.Fatal("reimport rebound the same observation to a different configuration")
	}
	fresh := `{"firewall":"snapshot-b","taken":"2026-11-18T10:00:00Z","since":"2026-09-01T00:00:00Z","counters":[{"rule":"web-in","hits":0}]}`
	if err := os.WriteFile(old, []byte(fresh), 0o600); err != nil {
		t.Fatal(err)
	}
	call("hits", "--name", "snapshot-b", "--file", old)
	check(nil, false, true, "--snapshot-name", "snapshot-b")
	if err := os.WriteFile(inventory, pair, 0o600); err != nil {
		t.Fatal(err)
	}
	// The standby observed its own replacement policy. Its count cannot
	// complete the primary's observation of the old policy under this ID.
	check(nil, false, false, "--inventory", inventory)

	// A reset timestamp does not say when an archived CSV was collected.
	csv := filepath.Join(store, "counters.csv")
	if err := os.WriteFile(csv, []byte("rule,hits,reset\nweb-in,0,2026-01-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, false, false, "--config", paloaltoConf, "--hits", csv)
	if err := os.WriteFile(csv, []byte("rule,hits,reset,taken\nweb-in,0,2026-01-01T00:00:00Z,2026-03-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, false, true, "--config", paloaltoConf, "--hits", csv)

	// Aliases of a single physical device cannot attest to its HA peer.
	// A second, independently addressed member completes the roster.
	for name, host := range map[string]string{"alias-a": "192.0.2.11", "alias-b": "::ffff:192.0.2.11", "peer": "192.0.2.12"} {
		call("collect", "--config", paloaltoConf, "--name", name, "--host", host)
		importHits(name)
	}
	roster := "firewalls:\n  - name: alias-a\n    cluster: pair\n  - name: alias-b\n    cluster: pair\n"
	if err := os.WriteFile(inventory, []byte(roster), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, true, false, "--inventory", inventory)
	check(nil, false, true, "--snapshot-name", "alias-a")
	sameSnapshot := "firewalls:\n  - name: one\n    cluster: pair\n    snapshot: alias-a\n  - name: two\n    cluster: pair\n    snapshot: alias-a\n"
	if err := os.WriteFile(inventory, []byte(sameSnapshot), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, true, false, "--inventory", inventory)
	if err := os.WriteFile(inventory, []byte(roster+"  - name: peer\n    cluster: pair\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(nil, false, true, "--inventory", inventory)

	// A legacy export archived before the configuration was available
	// needs an explicit association when subsequently reviewed.
	importHits("unbound-archive")
	call("collect", "--config", paloaltoConf, "--name", "unbound-archive")
	archive := filepath.Join(store, "unbound-archive.json")
	if code, _, _ := run(t, "", "hits", "--store", store, "--name", "unbound-archive", "--file", archive); code == cli.ExitOK {
		t.Fatal("reimport claimed a later baseline for an existing unversioned observation")
	}
	check([]string{"unbound-archive"}, false, false, "--snapshot-name", "unbound-archive")
	check(nil, false, true, "--snapshot-name", "unbound-archive", "--hits", archive)

	// Selecting a cluster cannot resolve an archive label shared between
	// distinct devices across the inventory.
	call("collect", "--config", paloaltoConf, "--name", "shared")
	importHits("shared")
	shared := "firewalls:\n  - name: edge-a\n    host: 192.0.2.13\n    snapshot: shared\n  - name: edge-b\n    host: 192.0.2.14\n    snapshot: shared\n"
	if err := os.WriteFile(inventory, []byte(shared), 0o600); err != nil {
		t.Fatal(err)
	}
	check([]string{"edge-a"}, false, false, "--inventory", inventory, "--cluster", "edge-a")
	if code, _, _ := run(t, "", "converge", "--store", store, "--inventory", inventory, "--cluster", "edge-b", "--hits", filepath.Join(store, "shared.json")); code != cli.ExitUsage {
		t.Fatalf("shared archive label became unique after filtering: exit %d", code)
	}
}
