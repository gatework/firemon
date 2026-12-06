package firemon_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/gatework/firemon"
)

func TestConfig_JSONRoundTrip(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	cfg.NATRules = []firemon.NATRuleSpec{{ID: "1", TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface, Interface: "eth0/0"}}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var back firemon.Config
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(cfg, &back, cmpopts.IgnoreFields(firemon.Config{}, "Location"), cmpopts.EquateEmpty(), cmp.Comparer(func(a, b interface{ String() string }) bool { return a.String() == b.String() })); diff != "" {
		t.Fatalf("round trip (-want +got):\n%s", diff)
	}
	a, _ := firemon.Compile(cfg)
	b, _ := firemon.Compile(&back)
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("fingerprint changed by a JSON round trip")
	}
}

// Fingerprinting normalizes declarations without reordering either the
// caller's configuration or the compiled snapshot used for rendering.
func TestFingerprintPreservesDeclarationOrder(t *testing.T) {
	t.Parallel()
	first := []firemon.Zone{{Name: "z"}, {Name: "a"}}
	cfg := &firemon.Config{Vendor: firemon.VendorHillstone, Zones: slices.Clone(first)}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Zones, first) || !slices.Equal(fw.Zones(), first) {
		t.Fatal("fingerprinting reordered declarations")
	}
	slices.Reverse(cfg.Zones)
	reordered, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if reordered.Fingerprint() != fw.Fingerprint() {
		t.Fatal("equivalent declarations have different fingerprints")
	}
}

func TestConfig_RejectsUnknownEnum(t *testing.T) {
	t.Parallel()
	var r firemon.SecurityRuleSpec
	if err := json.Unmarshal([]byte(`{"id":"1","action":"allow-ish"}`), &r); err == nil {
		t.Fatal("want error for unknown action")
	}
}

func TestCompiledConfigOwnsApplicationGroupsAndSource(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	cfg.ApplicationGroups = map[string][]string{"remote": {"ssh"}}
	cfg.AddSource(firemon.SourceRule, "1", "original")
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range []*firemon.Config{cfg, fw.Config()} {
		view.ApplicationGroups["remote"][0] = "other"
		view.Source[firemon.SourceKey(firemon.SourceRule, "1")][0] = "changed"
	}
	first, ok := fw.ApplicationGroupMembers("remote")
	if !ok || len(first) != 1 {
		t.Fatal("missing application group")
	}
	first[0] = "another"
	members, _ := fw.ApplicationGroupMembers("remote")
	snapshot := fw.Config()
	if members[0] != "ssh" || snapshot.Source[firemon.SourceKey(firemon.SourceRule, "1")][0] != "original" {
		t.Fatal("mutable view changed the compiled firewall")
	}
	rebuilt, err := firemon.Compile(snapshot)
	if err != nil || rebuilt.Fingerprint() != fw.Fingerprint() {
		t.Fatal("reading configuration changed the baseline")
	}
}
