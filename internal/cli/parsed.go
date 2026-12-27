package cli

import (
	"context"
	"io"
	"io/fs"
	"log/slog"
	"time"

	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

// readOnlyFiles permits verified reads from existing private directories.
// A cache miss falls back to parsing the source in memory.
type readOnlyFiles struct{ netconnector.PrivateFiles }

func (readOnlyFiles) PrepareDirectory(path string) error { return disk.CheckPrivate(path) }

func (readOnlyFiles) Lock(context.Context, string) (io.Closer, error) { return nil, fs.ErrPermission }

func (readOnlyFiles) Write(context.Context, string, []byte) error { return fs.ErrPermission }

func (o *options) parseSource(ctx context.Context, source workflow.Source, raw, zone string) (workflow.Loaded, error) {
	cfg, err := o.configParser(source.Platform, zone)(ctx, raw)
	if err != nil {
		return workflow.Loaded{}, err
	}
	started := time.Now()
	loaded, err := source.LoadParsed(ctx, raw, cfg)
	o.stage(ctx, "compile", started, err)
	return loaded, err
}

func (o *options) configParser(p bootstrap.Platform, zone string) netconnector.ContextParser {
	files := o.parsedFiles()
	preferDevice := o.timezoneDefault
	return func(ctx context.Context, raw string) (*firemon.Config, error) {
		// An SSH precheck or counter read can discover a device zone only
		// after opening the session. Never reuse the previous read's zone.
		parser, effective := p, zone
		fallback := false
		if preferDevice {
			_, declared := bootstrap.IdentifyConfig(raw)
			fallback = declared == ""
			if declared != "" && declared != zone {
				var err error
				parser, err = platformFor(p.Vendor, declared, p.ServiceOverrides)
				if err != nil {
					return nil, err
				}
				effective = declared
			}
		}
		started := time.Now()
		parsed := false
		cfg, err := filestore.Parsed(ctx, o.toolDir, files, parser.Vendor, effective, parser.Services, raw, func(ctx context.Context, text string) (*firemon.Config, error) {
			parsed = true
			return parser.ParseContext(ctx, text)
		})
		o.stage(ctx, "parse", started, err, slog.Bool("cache_hit", err == nil && !parsed))
		if err != nil {
			return nil, err
		}
		// Fallback is call-specific and must not leak into the parser cache.
		cfg.TimeZoneFallback = fallback
		return cfg, nil
	}
}

func (o *options) parsedFiles() filestore.Files {
	if o.read.Offline || o.fixedSet != nil || o.file != "" || o.cloudSnapshot != "" || o.snapshotID != "" {
		return readOnlyFiles{}
	}
	return netconnector.PrivateFiles{}
}
