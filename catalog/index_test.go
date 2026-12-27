package catalog_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/catalog"
	"github.com/gatework/firemon/vendors/hillstone"
	"github.com/gatework/firemon/vendors/paloalto"
)

func indexOf(t *testing.T, devices ...catalog.Configuration) *catalog.Index {
	t.Helper()
	idx, err := catalog.New(devices...)
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

func findOne(t *testing.T, idx *catalog.Index, f catalog.Filter) catalog.Object {
	t.Helper()
	page := idx.Find(f)
	if page.Total != 1 || len(page.Objects) != 1 {
		t.Fatalf("find %+v got %d objects: %+v", f, page.Total, page.Objects)
	}
	return page.Objects[0]
}

func TestSharedLocalAndReferencedBy(t *testing.T) {
	t.Parallel()
	cfg, err := new(paloalto.Parser).Parse(`set shared address host ip-netmask 192.0.2.1
set shared address shared-only ip-netmask 192.0.2.2
set shared address-group web static [ host missing ]
set vsys blue address host ip-netmask 198.51.100.1
set vsys blue address-group web static [ host shared-only ]
set shared address host description "shared address"
set vsys blue service-group ports members [ service-https ]
set vsys blue rulebase security rules allow source web
set vsys blue rulebase security rules allow service ports
set vsys blue rulebase security rules allow action allow`)
	if err != nil {
		t.Fatal(err)
	}
	idx := indexOf(t, catalog.Configuration{DeviceID: "fw-a", View: "primary", Config: cfg}, catalog.Configuration{DeviceID: "fw-b", View: "primary", Config: cfg})
	local := findOne(t, idx, catalog.Filter{DeviceID: "fw-a", Scope: catalog.ScopeLocal, Name: "host"})
	shared := findOne(t, idx, catalog.Filter{DeviceID: "fw-a", Scope: catalog.ScopeShared, Name: "host"})
	if local.ID.VirtualSystem != "blue" || local.Source.Origin != catalog.OriginDeclared || !slices.Equal(local.Source.Lines, []string{"set vsys blue address host ip-netmask 198.51.100.1"}) ||
		!shared.Shadowed || len(shared.Source.Lines) != 2 || !strings.HasPrefix(shared.Source.Lines[0], "set shared") {
		t.Fatalf("scope or native lines lost: local=%+v shared=%+v", local, shared)
	}
	for _, check := range []struct {
		target catalog.ID
		scope  catalog.Scope
	}{{local.ID, catalog.ScopeLocal}, {shared.ID, catalog.ScopeShared}} {
		refs := idx.ReferencedBy(check.target)
		if len(refs) != 1 || refs[0].From.Name != "web" || refs[0].From.Scope != check.scope || refs[0].From.DeviceID != "fw-a" {
			t.Fatalf("wrong group referring to %+v: %+v", check.target, refs)
		}
	}
	grp := findOne(t, idx, catalog.Filter{DeviceID: "fw-a", Name: "web", Scope: catalog.ScopeShared})
	if refs := idx.References(grp.ID); len(refs) != 2 || !slices.ContainsFunc(refs, func(r catalog.Reference) bool { return !r.Resolved && r.To.Name == "missing" }) {
		t.Fatalf("unknown shared member: %+v", refs)
	}
	local.Source.Lines[0] = "changed"
	again, ok := idx.Lookup(local.ID)
	if !ok || again.Source.Lines[0] == "changed" {
		t.Fatal("mutating a result changed the index")
	}
	builtIn := findOne(t, idx, catalog.Filter{DeviceID: "fw-a", Kind: catalog.KindService, Name: "service-https"})
	if builtIn.Source.Origin != catalog.OriginBuiltin || builtIn.Source.Reason == "" {
		t.Fatalf("predefined service: %+v", builtIn)
	}
	page := idx.Find(catalog.Filter{Kind: catalog.KindAddress, Name: "host", Limit: 1})
	if page.Total != 4 || len(page.Objects) != 1 || page.NextOffset != 1 {
		t.Fatalf("first page: %+v", page)
	}
	next := idx.Find(catalog.Filter{Kind: catalog.KindAddress, Name: "host", Limit: 1, Offset: page.NextOffset})
	if len(next.Objects) != 1 || next.Objects[0].ID == page.Objects[0].ID {
		t.Fatalf("unstable page: %+v", next)
	}
}

func TestNativeNATTablesAndModes(t *testing.T) {
	t.Parallel()
	cfg, err := new(hillstone.Parser).Parse(`address "lan"
  ip 10.0.0.1/32
exit
ip vrouter "red"
  snatrule id 1 from address-book "lan" to address-book "Any" trans-to ip 192.0.2.1 mode static
  dnatrule id 1 from address-book "Any" to address-book "lan" trans-to ip 198.51.100.1 port 8080
  bnatrule id 1 virtual ip 192.0.2.10 real address-book "lan"
exit
ip vrouter "blue"
  snatrule id 1 from address-book "lan" to address-book "Any" trans-to eif-ip mode dynamicport
exit`)
	if err != nil {
		t.Fatal(err)
	}
	idx := indexOf(t, catalog.Configuration{DeviceID: "stone", Config: cfg})
	page := idx.Find(catalog.Filter{Name: "1", Limit: 10})
	if page.Total != 4 {
		t.Fatalf("NAT entries collided: %+v", page)
	}
	for _, o := range page.Objects {
		if o.ID.Table == "" || o.ID.VirtualRouter == "" || len(o.Source.Lines) != 1 || o.RuleNumber != 1 {
			t.Fatalf("NAT declaration lost: %+v", o)
		}
		if strings.Contains(o.Source.Lines[0], "mode static") && o.ID.Kind != catalog.KindStaticNAT {
			t.Errorf("fixed SNAT: %+v", o)
		}
		if strings.Contains(o.Source.Lines[0], "dynamicport") && o.ID.Kind != catalog.KindDynamicNAT {
			t.Errorf("interface PAT: %+v", o)
		}
	}
	a := findOne(t, idx, catalog.Filter{Name: "lan"})
	if refs := idx.ReferencedBy(a.ID); len(refs) != 4 {
		t.Fatalf("NAT match/translation references: %+v", refs)
	}
}

func TestSameConfigIdentityAndMissingSource(t *testing.T) {
	t.Parallel()
	c := catalog.Configuration{DeviceID: "fw", Config: &firemon.Config{Vendor: firemon.VendorHillstone, Addresses: []firemon.Address{{Name: "legacy"}}}}
	if _, err := catalog.New(c, c); err == nil {
		t.Fatal("duplicate configuration identity accepted")
	}
	idx := indexOf(t, c)
	if o := findOne(t, idx, catalog.Filter{Name: "legacy"}); o.Source.Origin != catalog.OriginUnknown || o.Source.Reason == "" {
		t.Fatalf("invented native source: %+v", o)
	}
}

func TestForwardingAndExternalReferences(t *testing.T) {
	t.Parallel()
	cfg, err := new(paloalto.Parser).Parse(`set vsys blue address branch ip-netmask 192.0.2.1
set vsys blue address-group offices static [ branch ]
set vsys blue schedule night schedule-type recurring daily 01:00-02:00
set vsys blue rulebase pbf rules backup source offices
set vsys blue rulebase pbf rules backup schedule night
set vsys blue rulebase qos rules shape destination offices
set vsys blue rulebase qos rules shape service missing-service
set vsys blue rulebase dos rules throttle source offices`)
	if err != nil {
		t.Fatal(err)
	}
	idx := indexOf(t, catalog.Configuration{DeviceID: "edge", View: "active", ObservationID: "save-1", Config: cfg})
	offices := findOne(t, idx, catalog.Filter{Name: "offices"})
	refs := idx.ReferencedBy(offices.ID)
	if len(refs) != 3 {
		t.Fatalf("policy forwarding, QoS and DoS should each reference offices: %+v", refs)
	}
	for _, ref := range refs {
		if !ref.Resolved || ref.From.DeviceID != "edge" || ref.From.VirtualSystem != "blue" || ref.From.View != "active" {
			t.Fatalf("reference lost its resolution or scope: %+v", ref)
		}
		user, ok := idx.Lookup(ref.From)
		if !ok || user.ObservationID != "save-1" {
			t.Fatalf("reference user lost its observation: %+v", user)
		}
	}
	night := findOne(t, idx, catalog.Filter{Name: "night"})
	if users := idx.ReferencedBy(night.ID); len(users) != 1 || users[0].From.Name != "backup" || users[0].Role != "schedule" {
		t.Fatalf("the schedule should reference the forwarding rule: %+v", users)
	}
	qos := findOne(t, idx, catalog.Filter{Name: "qos shape"})
	if refs := idx.References(qos.ID); !slices.ContainsFunc(refs, func(r catalog.Reference) bool {
		return !r.Resolved && r.To.Kind == catalog.KindService && r.To.Name == "missing-service"
	}) {
		t.Fatalf("unresolved QoS operand disappeared: %+v", refs)
	}
	if !firemon.ReferencesOf(cfg).Live(firemon.ObjectRef{Kind: firemon.ObjectKindAddress, Name: "branch"}) {
		t.Fatal("reference graph should protect members of a group used by policy forwarding")
	}
}

func TestNativeTagSearchAndOwnership(t *testing.T) {
	t.Parallel()
	cfg, err := new(paloalto.Parser).Parse(`set shared address host ip-netmask 192.0.2.1
set shared address host tag "shared data"
set address host ip-netmask 192.0.2.2
set address host tag "local data"
set rulebase security rules permit action allow
set rulebase security rules permit tag "rule data"`)
	if err != nil {
		t.Fatal(err)
	}
	idx := indexOf(t, catalog.Configuration{DeviceID: "edge", Config: cfg})
	for _, tag := range []string{"shared data", "local data", "rule data"} {
		o := findOne(t, idx, catalog.Filter{Text: strings.ToUpper(tag)})
		if !slices.Equal(o.Tags, []string{tag}) {
			t.Fatalf("missing native tags: %+v", o)
		}
		o.Tags[0] = "changed"
		again, ok := idx.Lookup(o.ID)
		if !ok || again.Tags[0] != tag {
			t.Fatal("result shared tags with the catalog")
		}
	}
}
