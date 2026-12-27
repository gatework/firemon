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

func TestReadbackChecksPolicyNamespaceAndObjectMetadata(t *testing.T) {
	t.Parallel()
	source, err := platform(t, firemon.VendorHillstone).Parse("address \"entry\"\n  ip 192.0.2.1/32\nexit\nservice \"custom\"\n  tcp dst-port 8080\nexit\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*firemon.Config)
	}{
		{"virtual system", func(c *firemon.Config) { c.VirtualSystem = "other"; c.Declarations.VirtualSystem = "other" }},
		{"shared object", func(c *firemon.Config) {
			ref := firemon.ObjectRef{Kind: firemon.ObjectKindAddress, Name: c.Addresses[0].Name}
			c.Declarations.Shared = []firemon.SharedDeclaration{{ObjectRef: ref}}
		}},
		{"address tag", func(c *firemon.Config) { c.Addresses[0].Tags = []string{"unexpected"} }},
		{"service description", func(c *firemon.Config) { c.Services[0].Description = "unexpected" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			target, err := platform(t, firemon.VendorPaloAlto).MigrationTarget()
			if err != nil {
				t.Fatal(err)
			}
			control, err := migrate.Translate(source, migrate.Mapping{}, target)
			if err != nil || control.ReadbackIssue != "" {
				t.Fatalf("control: %v %s", err, control.ReadbackIssue)
			}
			parse := target.Parse
			target.Parse = func(text string) (*firemon.Config, error) {
				c, err := parse(text)
				if err == nil {
					if len(c.Addresses) == 0 || len(c.Services) == 0 || c.Declarations == nil {
						t.Fatal("missing test definitions")
					}
					tc.change(c)
				}
				return c, err
			}
			res, err := migrate.Translate(source, migrate.Mapping{}, target)
			if err != nil || res.ReadbackIssue == "" || !res.NeedsReview() {
				t.Fatalf("target drift accepted: %q, %v", res.ReadbackIssue, err)
			}
		})
	}
}

func TestReadbackListsEachDifference(t *testing.T) {
	t.Parallel()
	source, err := platform(t, firemon.VendorHillstone).Parse("address \"server\"\n  ip 192.0.2.10/32\nexit\n")
	if err != nil {
		t.Fatal(err)
	}
	target, err := platform(t, firemon.VendorPaloAlto).MigrationTarget()
	if err != nil {
		t.Fatal(err)
	}
	parse := target.Parse
	target.Parse = func(text string) (*firemon.Config, error) {
		cfg, err := parse(text)
		if err != nil {
			return nil, err
		}
		cfg.Addresses[0].Description = "altered"
		cfg.Addresses = append(cfg.Addresses, firemon.Address{Name: "spurious", Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr("192.0.2.77"))}})
		return cfg, nil
	}
	result, err := migrate.Translate(source, migrate.Mapping{}, target)
	if err != nil {
		t.Fatal(err)
	}
	if !result.NeedsReview() || !containsReview(result, migrate.ReviewReadback, "server") || !containsReview(result, migrate.ReviewReadback, "spurious") || !strings.Contains(result.ReadbackIssue, "2 records") {
		t.Fatalf("expected both details plus summary, got %+v / %s", result.ReviewIssues, result.ReadbackIssue)
	}
}
