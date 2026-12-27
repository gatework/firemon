package netconnector

import (
	"context"

	"github.com/gatework/netops/v2/change"
)

// PrepareWrites checks the running changes and their subsequent save.
func (s *session) PrepareWrites(ctx context.Context, commands []change.Command) error {
	return s.s.Preflight(ctx, commands, "", true)
}
