package design_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
)

func TestStaticReturnFromObservedEgress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                     string
		split, override, missing bool
		want                     design.NATStatus
	}{
		{name: "traced egress in another router", want: design.NATStatusSatisfied},
		{name: "correct publication with a different outbound translation", override: true, want: design.NATStatusConflict},
		{name: "one backend ingress lacks a return route", missing: true, want: design.NATStatusIndeterminate},
		{name: "both backend paths translate", split: true, want: design.NATStatusSatisfied},
		{name: "second backend path has a different translation", split: true, override: true, want: design.NATStatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := lab(rule("1", firemon.ActionPermit, "", "", nil, nil))
			cfg.Semantics.NATOrder = firemon.NATOrderSingle
			cfg.VirtualRouters = append(cfg.VirtualRouters, firemon.VirtualRouter{Name: "backend"})
			cfg.Interfaces[2].VirtualRouter = "backend"
			cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: prefix("172.16.0.10/32"), NextVirtualRouter: "backend"})
			if !tc.missing {
				cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "backend", Destination: prefix("203.0.113.0/30"), NextVirtualRouter: "vr"})
			}
			if tc.split {
				cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: prefix("172.16.0.10/32"), NextHop: netip.MustParseAddr("10.0.0.254")})
			}
			cfg.StaticMappings = []firemon.StaticMappingSpec{{ID: "publish", Real: inline("172.16.0.10/32"), Mapped: inline("198.51.100.80/32"), Zones: []string{"untrust"}, Precedence: 2}}
			if tc.override {
				from := "dmz"
				if tc.split {
					from = "trust"
				}
				cfg.NATRules = []firemon.NATRuleSpec{{ID: "other-source", From: []string{from}, Source: []firemon.AddressRef{inline("172.16.0.10/32")}, Precedence: 1,
					TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("198.51.100.99/32")}}}}
			}
			in := intent(t, "203.0.113.1", "172.16.0.10", "tcp/443")
			in.NAT = &design.NATIntent{Mode: design.NATModeStatic, Address: netip.MustParseAddr("198.51.100.80")}
			in.FromZone, in.VirtualRouter, in.IngressInterface = "untrust", "vr", "e0"
			fw, err := firemon.Compile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			planner := design.New(fw, design.Options{})
			observed, issue, err := planner.ObserveAccess(t.Context(), in)
			if err != nil || observed == nil || observed.Verdict != query.VerdictAllowed || (issue == "") != (tc.want == design.NATStatusSatisfied) {
				t.Fatalf("observed ACL or NAT differs: %v, %q, %v", observed, issue, err)
			}
			if tc.split && len(observed.Paths) != 2 {
				t.Fatalf("expected two backend paths, got %d", len(observed.Paths))
			}
			p, err := planner.Plan(in)
			if err != nil || p.NAT == nil || p.NAT.Status != tc.want || p.NAT.Reason != issue || len(p.Changes) != 0 {
				t.Fatalf("design disagrees with observation: %v, %v", p, err)
			}
		})
	}
}
