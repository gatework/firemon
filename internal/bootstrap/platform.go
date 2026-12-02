package bootstrap

import (
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/migrate"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/firemon/vendors/hillstone"
	"github.com/gatework/firemon/vendors/paloalto"
)

// Platform bundles one vendor's syntax capabilities (package platform).
type Platform = platform.Platform

// ErrMultipleVirtualSystems identifies an input that needs a separate export for each virtual system.
var ErrMultipleVirtualSystems = paloalto.ErrMultipleVirtualSystems

// ErrChangeVirtualSystem identifies a proposal whose target policy scope cannot be rendered.
var ErrChangeVirtualSystem = paloalto.ErrChangeVirtualSystem

// IdentifyConfig returns the vendor and any declared time zone of a backup.
func IdentifyConfig(text string) (firemon.Vendor, string) {
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case hillstone.IsConfigLine(line):
			return firemon.VendorHillstone, ""
		case paloalto.IsConfigLine(line):
			return firemon.VendorPaloAlto, paloalto.ConfigTimezone(text)
		}
	}
	return firemon.VendorUnset, ""
}

// MigrationTarget describes the platform as the target of a migration.
func MigrationTarget(p Platform) (migrate.Target, error) { return p.MigrationTarget() }

// Lookup returns the platform of vendor with schedules in loc. book, when
// not nil, is the predefined service book observed on the device.
func Lookup(vendor firemon.Vendor, loc *time.Location, book firemon.ServiceBook) (Platform, error) {
	return platform.For(vendor, platform.Options{Location: loc, Services: book})
}

// OpenSnapshots opens the private device snapshot store.
func OpenSnapshots(root string) (*filestore.Store, error) {
	return filestore.New(root, netconnector.PrivateFiles{})
}

// Journal opens the deployment history shared by CLI invocations.
func Journal(root string) (*filestore.Executions, string, error) {
	j, err := filestore.OpenExecutions(root)
	if err != nil {
		return nil, "", err
	}
	return j, root, nil
}
