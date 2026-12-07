package firemon_test

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/gatework/firemon"
)

// TestExternalUsesRoundTrip: snapshots store configurations as JSON; the
// reference enums must read back.
func TestExternalUsesRoundTrip(t *testing.T) {
	t.Parallel()
	in := firemon.Config{Vendor: firemon.VendorHillstone, ExternalUses: []firemon.ExternalUse{{Site: firemon.UseSiteQoS, ID: "qos p", Kind: firemon.ObjectKindSchedule, Name: "nights"}}}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out firemon.Config
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.ExternalUses[0] != in.ExternalUses[0] {
		t.Fatalf("got %+v", out.ExternalUses)
	}
}

// Concurrent readers of an older generation must still see its reference
// graph even when the input was edited before the first impact query.
func TestReferencesUseCompiledGeneration(t *testing.T) {
	t.Parallel()
	cfg := firemon.Config{Vendor: firemon.VendorHillstone, Schedules: []firemon.Schedule{{Name: "nights"}},
		ExternalUses: []firemon.ExternalUse{{Site: firemon.UseSiteQoS, ID: "qos p", Kind: firemon.ObjectKindSchedule, Name: "nights"}}}
	before, err := firemon.Compile(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ExternalUses[0].Name = "days"
	after, err := firemon.Compile(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	o := firemon.ObjectRef{Kind: firemon.ObjectKindSchedule, Name: "nights"}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			if len(before.References().Users(o)) != 1 || len(after.References().Users(o)) != 0 {
				t.Error("reference graph differs from its compiled generation")
			}
		})
	}
	group.Wait()
}

func TestReferencesProtectNATInterfaceAddressObjects(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{
		Vendor:    firemon.VendorPaloAlto,
		Addresses: []firemon.Address{{Name: "source-host"}, {Name: "destination-host"}},
		NATRules: []firemon.NATRuleSpec{{
			ID:                    "translate",
			TranslatedSource:      firemon.Translation{InterfaceAddressObject: "source-host"},
			TranslatedDestination: firemon.Translation{InterfaceAddressObject: "destination-host"},
		}},
	}
	refs := firemon.ReferencesOf(cfg)
	for _, name := range []string{"source-host", "destination-host"} {
		o := firemon.ObjectRef{Kind: firemon.ObjectKindAddress, Name: name}
		users := refs.Users(o)
		if !refs.Live(o) || len(users) != 1 || users[0].Site != firemon.UseSiteDynamicNAT || users[0].ID != "translate" {
			t.Errorf("%s should be protected by the NAT reference: %+v", name, users)
		}
	}
}
