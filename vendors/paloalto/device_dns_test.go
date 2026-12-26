package paloalto_test

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/vendors/paloalto"
)

const dnsTable = `FQDN Table : Request time 2027-01-01 00:00:00
--------------------------------------------------------------------------------
IP Address     Remaining TTL     Secs Since Refreshed
--------------------------------------------------------------------------------
VSYS : vsys1 (using mgmt-obj dnsproxy object)
API.Example.test. (Objectname api):
  192.0.2.1 17 15
  2001:db8::1 9 2
`

func TestDeviceDNSUsesShortestRemainingTTLAndScope(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	raw := dnsTable + `api.example.test (Objectname alias):
  2001:db8::1 20 2
  192.0.2.1 20 15
VSYS : vsys2 (using other dnsproxy object)
api.example.test (Objectname other):
  198.51.100.5 22 17
VSYS : shared (using mgmt-obj dnsproxy object)
`
	for _, tc := range []struct {
		scope string
		ttl   int
		ips   []netip.Addr
	}{
		{"", 9, []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}},
		{"vsys2", 22, []netip.Addr{netip.MustParseAddr("198.51.100.5")}},
	} {
		got, err := paloalto.ParseDeviceDNS(strings.ReplaceAll(raw, "\n", "\r\n"), tc.scope, at)
		if err != nil || len(got) != 1 || got[0].Name != "api.example.test" || !got[0].ObservedAt.Equal(at) ||
			!got[0].ExpiresAt.Equal(at.Add(time.Duration(tc.ttl)*time.Second)) || !slices.Equal(got[0].Addresses, tc.ips) {
			t.Fatalf("scope %q: %+v, %v", tc.scope, got, err)
		}
	}
}

func TestDeviceDNSRequiresFreshCompleteAnswer(t *testing.T) {
	t.Parallel()
	for _, input := range []string{
		"", "Invalid syntax.", strings.Replace(dnsTable, "vsys1", "vsys2", 1),
		strings.Replace(dnsTable, "vsys1", "shared", 1),
		strings.Replace(dnsTable, "API.Example.test.", "*.example.test", 1),
		strings.Replace(dnsTable, "192.0.2.1", "0.0.0.0", 1),
		strings.Replace(dnsTable, "2001:db8::1", "fe80::1%eth0", 1),
		strings.Replace(dnsTable, "9 2", "9", 1),
		strings.Replace(dnsTable, "9 2", "-3 2", 1),
		strings.Replace(dnsTable, "9 2", "0 2", 1),
		strings.Replace(dnsTable, "9 2", "4294967296 2", 1),
		strings.Replace(dnsTable, "9 2", "9 -1", 1),
		strings.Replace(dnsTable, "2027-01-01 00:00:00", "missing", 1),
		dnsTable + "VSYS : vsys2 (using other dnsproxy object)\n--More--\n",
		dnsTable + "--More--\n", dnsTable + "next.test (Objectname missing):\n", dnsTable + ":: unknown\n",
		dnsTable + "api.example.test (Objectname alias):\n198.51.100.5 10 2\n",
	} {
		if got, err := paloalto.ParseDeviceDNS(input, "vsys1", time.Unix(1000, 0)); err == nil || len(got) > 0 {
			t.Errorf("accepted unsupported answer %q", input)
		}
	}
	for _, header := range []string{"IP Address", "IP Address TTL Secs Since Refreshed"} {
		raw := strings.Replace(dnsTable, "IP Address     Remaining TTL     Secs Since Refreshed", header, 1)
		if _, err := paloalto.ParseDeviceDNS(raw, "vsys1", time.Unix(1000, 0)); !errors.Is(err, paloalto.ErrNoRemainingTTL) {
			t.Errorf("ambiguous lifetime %q: %v", header, err)
		}
	}
	if _, err := paloalto.ParseDeviceDNS(dnsTable, "", time.Time{}); err == nil {
		t.Fatal("missing observation time")
	}
}
