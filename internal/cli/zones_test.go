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
	const base = "LAB #bridge"
	const first = base + "-FW01-192.0.2.1"
	const second = base + "-FW02-192.0.2.2"
	const cluster = "lab: #bridge\npeer group"
	const zone = "inside, edge: #1"
	raw := fmt.Sprintf("set deviceconfig system hostname lab\nset deviceconfig high-availability enabled yes\n"+
		"set zone %q network layer2 ethernet1/1\nset zone outside network layer2 ethernet1/2\n", zone)
	dir := t.TempDir()
	for _, name := range []string{first, second} {
		if err := os.WriteFile(filepath.Join(dir, name+".txt"), []byte(raw), 0o600); err != nil {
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
	store := t.TempDir()
	for _, name := range []string{first, second} {
		code, _, diag := run(t, "", "snapshot", "import", "--config", filepath.Join(dir, name+".txt"), "--name", name, "--snapshot-store", store)
		if code != cli.ExitOK {
			t.Fatalf("collect: exit %d: %s", code, diag)
		}
	}
	for _, tc := range []struct {
		name    string
		args    []string
		cluster string
		roles   []string
	}{
		{"filename pair", []string{"--backup-dir", dir}, base, []string{"", ""}},
		{"backup with inventory", []string{"--backup-dir", dir, "--inventory", pair}, cluster, []string{"backup", "active"}},
		{"stored snapshots", []string{"--snapshot-store", store, "--inventory", pair}, cluster, []string{"backup", "active"}},
		{"only the standby is present", []string{"--snapshot-store", store, "--inventory", topology(standby)}, cluster, []string{"backup"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			code, out, diag := run(t, "", append([]string{"zones", "suggest"}, tc.args...)...)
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
