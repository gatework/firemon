package planfile_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/platform"
)

func parsePAN(t *testing.T, text string) (platform.Platform, *firemon.Firewall) {
	t.Helper()
	p, err := platform.For(firemon.VendorPaloAlto, platform.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := p.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(c)
	if err != nil {
		t.Fatal(err)
	}
	return p, fw
}

func TestCleanupCannotBypassSharedDynamicOrRestorationReview(t *testing.T) {
	t.Parallel()
	const input = `set address blue-ip ip-netmask 192.0.2.9/32
set address blue-ip tag blue
set address untagged ip-netmask 192.0.2.10/32
set address-group dynamic-blue dynamic filter blue
set address-group nested static [ dynamic-blue ]
set rulebase security rules use-blue source nested
set rulebase security rules use-blue action allow
set shared service shared-https protocol tcp port 443
set shared service shadow protocol tcp port 8443
set service-group shadow members [ shared-https ]
set service override-port protocol tcp port 443 override no
set schedule weekday schedule-type recurring weekly monday [ 10:00-12:00 ]
set schedule weekday description "line one
line two"
`
	_, fw := parsePAN(t, input)
	rep := converge.Analyze(fw, converge.Options{})
	for _, subject := range []string{"address:blue-ip", "address:untagged", "service:shared-https", "service-group:shadow", "service:override-port", "schedule:weekday"} {
		id := "unused-object:" + subject
		f, ok := rep.Find(id)
		if !ok || f.Tier != converge.TierReview || f.Detail == "" {
			t.Fatalf("%s lost review protection: %+v", id, rep.Findings)
		}
		sel := converge.Selection{IDs: []string{id}}
		if _, err := converge.Plan(fw, rep, sel, converge.PlanOptions{}); !errors.Is(err, converge.ErrNotSafe) {
			t.Errorf("%s: %v", id, err)
		}
		f.Tier = converge.TierSafe
		forged := converge.Report{Baseline: fw.Fingerprint(), Findings: []converge.Finding{f}}
		if _, err := converge.Plan(fw, forged, sel, converge.PlanOptions{}); !errors.Is(err, converge.ErrNotSafe) {
			t.Errorf("forged finding %s: %v", id, err)
		}
	}
	cfg := fw.Config()
	if err := design.Apply(cfg, []design.Change{design.DeleteAddress{Address: cfg.Addresses[0]}}); err == nil {
		t.Fatal("direct change removed a potential group member")
	}
}

func TestCleanupApprovalBindsMetadataAndScope(t *testing.T) {
	t.Parallel()
	const base = "set deviceconfig system hostname lab\n"
	const input = `set address blue-ip ip-netmask 192.0.2.9/32
set address blue-ip tag [ green blue ]
set address blue-ip description "test host"
set service svc protocol tcp port 8443
set service svc tag group-tag
set service-group grp members [ svc ]
set service-group grp description "test service"
set service-group grp tag group-tag
set schedule weekday schedule-type recurring weekly monday [ 10:00-12:00 ]
set schedule weekday description "business hours"
`
	pl, fw := parsePAN(t, base+input)
	cfg := fw.Config()
	if !slices.Equal(cfg.Addresses[0].Tags, []string{"blue", "green"}) || cfg.ServiceGroups[0].Description != "test service" {
		t.Fatal("native metadata dropped")
	}
	cfg.Addresses[0].Tags[0] = "changed"
	if fw.Config().Addresses[0].Tags[0] != "blue" {
		t.Fatal("mutable tag leaked into compiled model")
	}
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return at }
	report := converge.Analyze(fw, converge.Options{Now: now})
	p, err := converge.Plan(fw, report, converge.Selection{}, converge.PlanOptions{Now: now, Naming: pl.Naming})
	if err != nil || len(p.Changes) != 4 {
		t.Fatalf("expected four restorable objects: %v, %+v", err, report.Findings)
	}
	d := device.Device{ID: "lab", Mgmt: netip.MustParseAddr("192.0.2.21"), Platform: fw.Vendor().PlatformKey()}
	b := planfile.Binding{Target: d, TimeZone: "UTC", SSHPort: 22}
	meta := change.Meta{Created: at}
	e, err := planfile.SealBoundContext(t.Context(), fw, pl, p, meta, false, b)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := planfile.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, script, err := doc.Replay(fw, pl, at)
	if err != nil {
		t.Fatal(err)
	}
	_, restored := parsePAN(t, base+strings.Join(script.Rollback, "\n"))
	if restored.Fingerprint() != fw.Fingerprint() {
		t.Fatal("native rollback changed metadata")
	}
	_, empty := parsePAN(t, base)
	if empty.Fingerprint() != p.ExpectedFingerprint() {
		t.Fatal("prediction differs from clean native readback")
	}
	b.TimeZoneFallback = true
	if _, err := planfile.SealBoundContext(t.Context(), fw, pl, p, meta, false, b); !errors.Is(err, planfile.ErrReview) {
		t.Fatalf("conflicting zone evidence accepted: %v", err)
	}
	for _, changed := range []string{
		strings.Replace(input, "green", "red", 1),
		strings.ReplaceAll(input, "set address ", "set shared address "),
		strings.Replace(input, "business hours", "after hours", 1),
		"set shared address blue-ip ip-netmask 192.0.2.22/32\n" + input,
	} {
		_, drift := parsePAN(t, base+changed)
		if fw.Fingerprint() == drift.Fingerprint() {
			t.Fatal("change did not affect baseline")
		}
		if _, err := planfile.SealBoundContext(t.Context(), drift, pl, p, meta, false, planfile.Binding{Target: d, TimeZone: "UTC", SSHPort: 22}); err == nil {
			t.Fatal("stale approval sealed")
		}
		if _, _, err := doc.Replay(drift, pl, at); !errors.Is(err, planfile.ErrReview) {
			t.Fatalf("stale approval replayed: %v", err)
		}
	}
}
