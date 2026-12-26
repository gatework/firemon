package firemon_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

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

func TestCompile_InvalidConfigReturnsError(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(*firemon.Config)
	}{
		{"address stage", func(c *firemon.Config) { c.Semantics.PolicyDestination = 255 }},
		{"NAT order", func(c *firemon.Config) { c.Semantics.NATOrder = 255 }},
		{"rule action", func(c *firemon.Config) { c.Rules[0].Action = 255 }},
		{"zone scope", func(c *firemon.Config) { c.Rules[0].Scope = 255 }},
		{"invalid time", func(c *firemon.Config) { c.Rules[0].Window.End = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := sampleConfig()
			tc.change(cfg)
			if fw, err := firemon.Compile(cfg); fw != nil || !errors.Is(err, firemon.ErrInvalidConfig) {
				t.Fatalf("invalid SDK config returned a firewall or unclassified error: %v", err)
			}
		})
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

func TestConfig_HandlingIsSnapshotOwned(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	cfg.Rules[0].Handling = []string{"original"}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Rules[0].Handling[0] = "caller"
	fw.Config().Rules[0].Handling[0] = "copy"
	if got := fw.Rules()[0].Spec().Handling[0]; got != "original" {
		t.Errorf("compiled handling changed to %q", got)
	}
}
