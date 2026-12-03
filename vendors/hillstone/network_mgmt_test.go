package hillstone_test

import (
	"testing"

	"github.com/gatework/firemon/vendors/hillstone"
)

// MGT0 is the out-of-band management port whatever zone it is in; data
// ports are not.
func TestParse_ManagementPort(t *testing.T) {
	t.Parallel()
	cfg, err := hillstone.New(hillstone.Options{}).Parse("interface MGT0 local\n  zone  \"trust\"\n  ip address 10.9.0.5 255.255.0.0\nexit\ninterface ethernet0/1\n  zone  \"trust\"\n  ip address 10.8.0.1 255.255.0.0\nexit\n")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, i := range cfg.Interfaces {
		got[i.Name] = i.Management
	}
	if !got["MGT0"] || got["ethernet0/1"] {
		t.Fatalf("management %v", got)
	}
}
