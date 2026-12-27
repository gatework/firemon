package operator

import (
	local "github.com/gatework/firemon/internal/cli"
	"github.com/gatework/netops/v2/bootstrap"
)

// LayoutSpec declares the module's storage and offline configuration check.
func LayoutSpec() bootstrap.ModuleSpec {
	return bootstrap.ModuleSpec{
		Name:     "firemon",
		Purposes: []bootstrap.Purpose{bootstrap.Cache, bootstrap.Collections, bootstrap.Changes, bootstrap.Observations, bootstrap.Recordings},
		Validate: local.ValidateDocument,
	}
}
