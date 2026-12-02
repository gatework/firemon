package cli

import (
	"context"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

func (o *options) parseSource(ctx context.Context, source workflow.Source, raw, zone string) (workflow.Loaded, error) {
	cfg, err := o.configParser(source.Platform, zone)(ctx, raw)
	if err != nil {
		return workflow.Loaded{}, err
	}
	return source.LoadParsed(ctx, raw, cfg)
}

func (o *options) configParser(p bootstrap.Platform, zone string) netconnector.ContextParser {
	return func(ctx context.Context, raw string) (*firemon.Config, error) {
		return filestore.Parsed(ctx, o.toolDir, netconnector.PrivateFiles{}, p.Vendor, zone, p.Services, raw, p.ParseContext)
	}
}
