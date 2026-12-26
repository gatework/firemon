package migrate_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/migrate"
)

func TestReadbackRejectsExtraRecords(t *testing.T) {
	t.Parallel()
	source, err := platform(t, firemon.VendorHillstone).Parse(strings.Split(stoneConf, "ip vrouter")[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*firemon.Config)
	}{
		{"route", func(c *firemon.Config) {
			c.Routes = append(c.Routes, firemon.Route{Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1")})
		}},
		{"policy", func(c *firemon.Config) {
			c.PolicyRoutes = append(c.PolicyRoutes, firemon.PolicyRoute{Policy: "unexpected", ID: "1", Action: firemon.PolicyRouteDiscard})
		}},
		{"binding", func(c *firemon.Config) {
			c.PolicyBindings = append(c.PolicyBindings, firemon.PolicyBinding{Policy: "unexpected", Zone: "trust"})
		}},
		{"address", func(c *firemon.Config) {
			c.Addresses = append(c.Addresses, firemon.Address{Name: "extra", Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr("198.51.100.90"))}})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target, err := platform(t, firemon.VendorPaloAlto).MigrationTarget()
			if err != nil {
				t.Fatal(err)
			}
			res, err := migrate.Translate(source, migrate.Mapping{}, target)
			if err != nil || res.ReadbackIssue != "" {
				t.Fatalf("control: %v %s", err, res.ReadbackIssue)
			}
			original := target.Parse
			target.Parse = func(text string) (*firemon.Config, error) {
				cfg, err := original(text)
				if err == nil {
					tc.change(cfg)
				}
				return cfg, err
			}
			res, err = migrate.Translate(source, migrate.Mapping{}, target)
			if err != nil || res.ReadbackIssue == "" || !res.NeedsReview() {
				t.Fatalf("extra definition accepted: %q, %v", res.ReadbackIssue, err)
			}
		})
	}
}
