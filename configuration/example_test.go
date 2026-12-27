package configuration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/catalog"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
)

// An application imports a known physical member, reopens the approved inputs,
// and uses the same first-match evidence and plan replay as the CLI.
func ExampleArchive() {
	ctx := context.Background()
	root, err := os.MkdirTemp("", "firemon-review-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(root)
	backup := filepath.Join(root, "backups")
	if err := os.Mkdir(backup, 0700); err != nil {
		panic(err)
	}
	const stone = `hostname edge
zone "trust"
exit
zone "untrust"
exit
interface ethernet0/0
  zone "trust"
  ip address 10.0.0.1 255.255.255.0
exit
interface ethernet0/1
  zone "untrust"
  ip address 203.0.113.1 255.255.255.0
exit
ip vrouter "trust-vr"
  ip route 0.0.0.0/0 203.0.113.254
  snatrule id 9 from ip 10.0.0.0/24 to address-book "Any" service "Any" eif ethernet0/1 trans-to ip 203.0.113.1 mode dynamicport
exit
policy-global
  rule id 15
    action deny
    src-zone "trust"
    dst-zone "untrust"
    src-addr "Any"
    dst-addr "Any"
    service "Any"
  exit
exit
`
	if err := os.WriteFile(filepath.Join(backup, "edge-192.0.2.1.txt"), []byte(stone), 0600); err != nil {
		panic(err)
	}
	archive := configuration.Archive{CacheDir: filepath.Join(root, "cache"), Environment: "lab"}
	target := configuration.Target{
		Device:   device.Device{ID: "edge", Name: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"},
		Topology: yamlfile.Firewall{Name: "edge"}, TimeZone: "UTC",
	}
	imported, err := archive.Import(ctx, configuration.ImportRequest{Directory: backup, Scope: configuration.Scope{Targets: []configuration.Target{target}}})
	if err != nil {
		panic(err)
	}
	set, err := archive.OpenSnapshotSet(ctx, imported.ID)
	if err != nil {
		panic(err)
	}
	member := set.Members[0]
	objects, err := catalog.New(catalog.Configuration{DeviceID: member.Device.ID, Config: member.Config, ObservationID: set.ID})
	if err != nil {
		panic(err)
	}
	guard := objects.Find(catalog.Filter{Kind: catalog.KindSecurityRule, Name: "15"}).Objects[0]
	fmt.Println("native rule", guard.ID.Name, "ordinal", guard.RuleNumber)

	input, err := intake.Parse("10.0.0.9", "198.51.100.10", "22", intake.Options{})
	if err != nil {
		panic(err)
	}
	intent := design.ForScope(input.BaseScope())
	intent.Name, intent.Override = "REQ-22", true
	analyzer := access.NewAnalyzer(set.Inventory)
	current, err := analyzer.EvaluateTargets(ctx, intent.Request(time.Time{}), input.Targets)
	if err != nil {
		panic(err)
	}
	fmt.Println("current", current.Verdict, current.Disposition)
	nat, err := set.Inventory.LookupNAT(ctx, inventory.NATQuery{Address: input.Src, Destination: input.Dst, Service: input.Service})
	if err != nil {
		panic(err)
	}
	entry := nat.Mappings[0].Entries[0]
	fmt.Println("outbound NAT", entry.RuleID, entry.Translated, "PAT", entry.PortTranslation)

	proposal, err := analyzer.PlanTargets(ctx, intent, input.Targets)
	if err != nil {
		panic(err)
	}
	for _, selected := range proposal.Plans {
		if !selected.Plan.Ready() {
			continue
		}
		binding := planfile.Binding{Target: member.Device, Environment: set.Environment, Snapshot: set.ID, SSHPort: 22,
			TimeZone: member.Firewall.Location().String(), ServiceOverrides: member.Platform.ServiceOverrides}
		approval, err := planfile.SealBoundContext(ctx, member.Firewall, member.Platform, selected.Plan, change.Meta{Created: time.Now().UTC()}, false, binding)
		if err != nil {
			panic(err)
		}
		raw, err := json.Marshal(approval)
		if err != nil {
			panic(err)
		}
		document, err := planfile.Decode(raw)
		if err != nil {
			panic(err)
		}
		_, script, err := document.ReplayContext(ctx, member.Firewall, member.Platform, document.ReviewedAt())
		if err != nil {
			panic(err)
		}
		fmt.Println("review", proposal.Disposition, "forward", len(script.Commands) > 0, "rollback", len(script.Rollback) > 0)
	}
	// Output:
	// native rule 15 ordinal 1
	// current denied change_required
	// outbound NAT 9 203.0.113.1 PAT true
	// review verified_change forward true rollback true
}
