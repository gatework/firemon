package migrate

import (
	"context"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

// Target describes the destination platform.
type Target struct {
	Vendor       firemon.Vendor
	Semantics    firemon.Semantics
	Capabilities firemon.Capabilities
	// Sanitize adapts names to the target's rules; nil keeps them.
	Sanitize func(string) string
	// Services are the target's predefined services.
	Services firemon.ServiceBook
	// Render writes a plan in the target's syntax and Parse reads a target
	// configuration, so that a translation can be checked by parsing what
	// it renders; nil when the caller does not provide them.
	Render func(plan *design.Plan) (design.Script, error)
	Parse  func(text string) (*firemon.Config, error)
	// ParseContext is preferred by TranslateContext when the target supports cancellation.
	ParseContext func(context.Context, string) (*firemon.Config, error)
}
