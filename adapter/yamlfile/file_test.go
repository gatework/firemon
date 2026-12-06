package yamlfile_test

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/firemon/adapter/yamlfile"
)

func TestParse(t *testing.T) {
	t.Parallel()
	f, err := yamlfile.Parse([]byte(`
firewalls:
  - name: fw1
    cluster: site
    protected:
      - zone: lan
        networks: [10.1.0.0/16, 10.9.9.9]
        exclude: [10.1.255.0/24]
  - name: fw2
    cluster: site
`))
	if err != nil {
		t.Fatal(err)
	}
	ps, err := f.Protections(t.Context())
	if err != nil || len(ps) != 1 || len(ps[0].Networks) != 2 || ps[0].Networks[1].Bits() != 32 || ps[0].Zone != "lan" {
		t.Fatalf("protections %+v %v", ps, err)
	}

}

func TestParse_Rejects(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"firewalls:\n  - name: a\n    snapshot: retired\n",
		"firewalls:\n  - name: a\n    protectd: []\n",
		"firewalls:\n  - name: a\n  - name: a\n",
		"firewalls:\n  - name: a\n    protected:\n      - networks: [10.0.0.300/8]\n",
		"firewalls:\n  - cluster: x\n",
	} {
		if _, err := yamlfile.Parse([]byte(in)); err == nil {
			t.Errorf("want error for %q", in)
		}
	}
}

func TestParse_ZoneBindings(t *testing.T) {
	t.Parallel()
	f, err := yamlfile.Parse([]byte(`firewalls:
  - name: fw1
    protected_zone: trust
    protected: [{networks: [10.1.0.0/16]}]
    zones:
      - {zone: dmz, protected: true, networks: [172.16.0.0/24]}
      - {zone: untrust, networks: [0.0.0.0/0], exclude: [10.0.0.0/8]}
      - {virtual_router: multi, networks: [0.0.0.0/0], exclude: [10.0.0.0/8]}
`))
	if err != nil {
		t.Fatal(err)
	}
	bs, err := f.ZoneBindings()
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, len(bs))
	for i, b := range bs {
		got[i] = fmt.Sprintf("%s %v %v %v", b.Zone, b.Protected, b.Networks, b.Exclude)
	}
	want := []string{"trust true [10.1.0.0/16] []", "dmz true [172.16.0.0/24] []", "untrust false [0.0.0.0/0] [10.0.0.0/8]", " false [0.0.0.0/0] [10.0.0.0/8]"}
	if !slices.Equal(got, want) {
		t.Fatalf("bindings %q", got)
	}
	if _, err := yamlfile.Parse([]byte("firewalls:\n  - name: fw1\n    zones: [{networks: [10.0.0.0/8]}]\n")); err == nil {
		t.Fatal("a binding without a zone is refused")
	}
}

func TestPeerNetworks(t *testing.T) {
	f, err := yamlfile.Parse([]byte("firewalls: [{name: fw, zones: [{zone: inside, protected: true, networks: [192.0.2.0/24], peer_networks: [198.51.100.0/24]}]}]"))
	if err != nil {
		t.Fatal(err)
	}
	bs, err := f.ZoneBindings()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addr     string
		excluded bool
	}{{"198.51.100.2", false}, {"198.51.101.2", true}, {"2001:db8::1", true}} {
		a := netip.MustParseAddr(tc.addr)
		if got := slices.ContainsFunc(bs[0].ExcludePeers, func(p netip.Prefix) bool { return p.Contains(a) }); got != tc.excluded {
			t.Errorf("excluded(%s) = %v", a, got)
		}
	}
}
