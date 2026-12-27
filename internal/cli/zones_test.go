package cli_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/cli"
)

func TestZonesSuggest_InventoryYAML(t *testing.T) {
	t.Parallel()
	const base = "LAB"
	const first = base + "-FW01"
	const second = base + "-FW02"
	const cluster = "lab: #bridge\npeer group"
	const zone = "inside, edge: #1"
	raw := fmt.Sprintf("set deviceconfig system hostname lab\nset deviceconfig high-availability enabled yes\n"+
		"set zone %q network layer2 ethernet1/1\nset zone outside network layer2 ethernet1/2\n", zone)
	dir := t.TempDir()
	for i, name := range []string{first, second} {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%s-192.0.2.%d.txt", name, i+1)), []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	topology := func(members string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "inventory.yml")
		if err := os.WriteFile(p, []byte("firewalls:\n"+members), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	standby := fmt.Sprintf("  - name: %q\n    cluster: %q\n    role: backup\n", first, cluster)
	active := fmt.Sprintf("  - name: %q\n    cluster: %q\n    role: active\n", second, cluster)
	pair := topology(active + standby)
	dir = observedBackup(t, dir, fixtureObservationTime())
	env, id := importFirewallDir(t, dir)
	pairID := importSnapshot(t, env, dir, "--topology", pair)
	standbyID := importSnapshot(t, env, dir, "--topology", topology(standby))
	for _, tc := range []struct {
		name    string
		args    []string
		cluster string
		roles   []string
	}{
		{"filename pair", []string{"--snapshot", id}, base, []string{"", ""}},
		{"backup with inventory", []string{"--snapshot", pairID}, cluster, []string{"backup", "active"}},
		{"stored snapshots", []string{"--offline", "--topology", pair}, cluster, []string{"backup", "active"}},
		{"only the standby is present", []string{"--snapshot", standbyID, "--select", first}, cluster, []string{"backup"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, diag := runEnv(t, env, "", append([]string{"zones", "suggest"}, tc.args...)...)
			if code != cli.ExitOK {
				t.Fatalf("exit %d: %s", code, diag)
			}
			f, err := yamlfile.Parse([]byte(out))
			if err != nil {
				t.Fatal(err)
			}
			if len(f.Firewalls) != len(tc.roles) {
				t.Fatalf("got %d members", len(f.Firewalls))
			}
			for i, role := range tc.roles {
				fw := f.Firewalls[i]
				if fw.Name != [2]string{first, second}[i] || fw.Cluster != tc.cluster || fw.Role != role ||
					len(fw.Zones) != 2 || fw.Zones[0].Zone != zone || fw.Zones[1].Zone != "outside" {
					t.Errorf("member %d: %+v", i, fw)
				}
			}
		})
	}
}
