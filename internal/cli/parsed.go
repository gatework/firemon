package cli

import (
	"context"
	"io"
	"io/fs"

	"github.com/gatework/netops/store/disk"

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
	return source.LoadParsed(ctx, raw, cfg)
}

func (o *options) configParser(p bootstrap.Platform, zone string) netconnector.ContextParser {
	files := o.parsedFiles()
	return func(ctx context.Context, raw string) (*firemon.Config, error) {
		return filestore.Parsed(ctx, o.toolDir, files, p.Vendor, zone, p.Services, raw, p.ParseContext)
	}
}

func (o *options) parsedFiles() filestore.Files {
	if o.read.Offline || o.fixedSet != nil || o.file != "" || o.cloudSnapshot != "" || o.snapshotID != "" {
		return readOnlyFiles{}
	}
	return netconnector.PrivateFiles{}
}
