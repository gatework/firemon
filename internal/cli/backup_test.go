package cli

import (
	"maps"
	"testing"

	"github.com/gatework/firemon/adapter/yamlfile"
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
