package cli

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/workflow"
)

func TestPairByName(t *testing.T) {
	t.Parallel()
	m := func(name, host string, ha bool) backupMember {
		return backupMember{name: name + "-" + host, host: host, ha: ha}
	}
	members := []backupMember{
		m("LAB2-IN-FW01", "192.0.2.1", true), m("LAB2-IN-FW02", "192.0.2.2", true),
		m("LAB8-FW01", "192.0.2.3", true), m("LAB8-FW02", "192.0.2.4", true),
		m("LAB4-FW1", "192.0.2.5", true), m("LAB4-FW2", "192.0.2.6", false), // only one runs HA
		m("LAB2-ISP-FW01", "192.0.2.7", true), // alone
		m("LAB9-IN-FW01", "192.0.2.8", true), m("LAB9-IN-FW02", "192.0.2.9", true),
	}
	topology := map[string]yamlfile.Firewall{
		"LAB9-IN-FW01-192.0.2.8": {Cluster: "LAB9-IN"}, "LAB9-IN-FW02-192.0.2.9": {Cluster: "LAB9-IN"},
	}
	want := map[string]string{
		"LAB2-IN-FW01-192.0.2.1": "LAB2-IN", "LAB2-IN-FW02-192.0.2.2": "LAB2-IN",
		"LAB8-FW01-192.0.2.3": "LAB8", "LAB8-FW02-192.0.2.4": "LAB8",
		"LAB9-IN-FW01-192.0.2.8": "LAB9-IN", "LAB9-IN-FW02-192.0.2.9": "LAB9-IN",
	}
	if got := pairByName(members, topology); !maps.Equal(got, want) {
		t.Errorf("clusters\n got %v\nwant %v", got, want)
	}
}

func TestBackupTopologyBindsInventoryToPhysicalMembers(t *testing.T) {
	t.Parallel()
	members := []backupMember{
		{name: "branch-192.0.2.1", host: "192.0.2.1"},
		{name: "edge-2001:0db8:0000::2", host: "2001:0db8:0000::2"},
		{name: "unregistered-192.0.2.3", host: "192.0.2.3"},
	}
	const raw = `firewalls:
  - name: branch
    host: "::ffff:192.0.2.1"
    cluster: branch-ha
    role: active
    protected: [{zone: clients, virtual_router: branch-vr, networks: [192.0.2.0/24]}]
  - name: edge-2001:db8::2.txt
    cluster: branch-ha
    role: backup
  - name: missing
    protected: [{zone: other, networks: [198.51.100.0/24]}]
`
	path := filepath.Join(t.TempDir(), "inventory.yml")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	o := &options{inventoryFile: path}
	topology, zones, err := o.backupTopology(t.Context(), members)
	if err != nil {
		t.Fatal(err)
	}
	if len(topology) != 2 || !topology[members[0].name].Active() || topology[members[1].name].Role != "backup" {
		t.Errorf("HA topology = %+v", topology)
	}
	if len(zones) != 1 || zones[0].Firewall != "branch-192.0.2.1" || zones[0].VirtualRouter != "branch-vr" || zones[0].Zone != "clients" {
		t.Errorf("zone ownership = %+v", zones)
	}
	if members[0].name != "branch-192.0.2.1" || members[1].name != "edge-2001:0db8:0000::2" || members[2].name != "unregistered-192.0.2.3" {
		t.Errorf("member names = %s, %s, %s", members[0].name, members[1].name, members[2].name)
	}
}

func TestMatchBackupMembers(t *testing.T) {
	t.Parallel()
	members := []backupMember{
		{name: "branch-192.0.2.1", host: "192.0.2.1"},
		{name: "branch-192.0.2.2", host: "192.0.2.2"},
		{name: "edge-fe80::1%en-1", host: "fe80::1%en-1", loaded: workflow.Loaded{Config: &firemon.Config{Hostname: "gateway"}}},
		{name: "border-192.0.2.4", host: "192.0.2.4"},
	}
	for _, tc := range []struct {
		name, host string
		index      int
		wantErr    string
	}{
		{name: "branch-192.0.2.1", index: 0},
		{name: "branch", host: "192.0.2.2", index: 1},
		{name: "edge", index: 2},
		{name: "gateway", index: 2},
		{name: "new-alias", host: "192.0.2.4", index: 3},
		{name: "::ffff:192.0.2.4", index: 3},
		{name: "branch", wantErr: "多条同名记录"},
		{name: "branch-192.0.2.1", host: "192.0.2.2", wantErr: "名称地址与 host"},
		{name: "border", host: "192.0.2.2", wantErr: "同名记录"},
		{name: "edge", host: "fe80::1%en-2", wantErr: "同名记录"},
		{name: "border", host: "not-an-address", wantErr: "无法核对"},
	} {
		t.Run(tc.name+"/"+tc.host, func(t *testing.T) {
			t.Parallel()
			entry := yamlfile.Firewall{Name: tc.name, Host: tc.host}
			got, err := matchBackupMembers(members, []yamlfile.Firewall{entry})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("error = %v, want %s", err, tc.wantErr)
				}
				return
			}
			if err != nil || len(got) != 1 || got[tc.index].Name != tc.name {
				t.Errorf("match = %+v, %v", got, err)
			}
		})
	}
	entries := []yamlfile.Firewall{{Name: "border"}, {Name: "alias", Host: "::ffff:192.0.2.4"}}
	if _, err := matchBackupMembers(members, entries); err == nil || !strings.Contains(err.Error(), "重复登记") {
		t.Errorf("duplicate registration error = %v", err)
	}
	duplicate := backupMember{name: "other-::ffff:192.0.2.1", host: "::ffff:192.0.2.1"}
	if _, err := matchBackupMembers(append(members, duplicate), nil); err == nil || !strings.Contains(err.Error(), "多条设备记录") {
		t.Errorf("duplicate backup error = %v", err)
	}
}

func TestPolicyMembers(t *testing.T) {
	entries := []yamlfile.Firewall{
		{Name: "standby", Cluster: "edge", Role: "backup"},
		{Name: "primary", Cluster: "edge", Role: "active"},
		{Name: "standalone"},
	}
	o := options{topology: &yamlfile.File{Firewalls: entries}}
	selected, err := o.policyMembers(entries, nil)
	if err != nil || len(selected) != 2 || selected[0].Name != "primary" || selected[1].Name != "standalone" || entries[0].Name != "standby" {
		t.Fatalf("selection %v: %v", selected, err)
	}
	if only, err := o.policyMembers(entries[:1], nil); err != nil || len(only) != 0 || len(o.policyGaps) != 1 || o.policyGaps[0].ClusterID != "edge" {
		t.Fatalf("standby-only scope: members %v, gaps %v, error %v", only, o.policyGaps, err)
	}
	if err := o.checkPolicyTarget(t.Context(), memberIdentity{name: "standby", host: "192.0.2.10"}); err == nil {
		t.Fatal("standby accepted as a direct policy target")
	}
}
