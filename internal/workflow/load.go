package workflow

import (
	"context"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
)

// Source identifies the file or device from which configuration text was read.
type Source struct {
	Platform bootstrap.Platform
	File     string
	Host     string
	Now      func() time.Time
}

// Loaded is a parsed and compiled configuration.
type Loaded struct {
	DeviceDNS []firemon.DeviceDNSRecord
	Config    *firemon.Config
	Firewall  *firemon.Firewall
	// Raw is the configuration text, empty for compiled snapshots.
	Raw      string
	Host     string
	Evidence inventory.Evidence
}

// FromConfig compiles an already parsed configuration, such as a stored
// snapshot.
func FromConfig(cfg *firemon.Config) (Loaded, error) {
	fw, err := firemon.Compile(cfg)
	if err != nil {
		return Loaded{}, err
	}
	return Loaded{Config: cfg, Firewall: fw, Evidence: inventory.Evidence{Source: "model", Fingerprint: fw.Fingerprint()}}, nil
}

// Parse compiles the text and records the origin of this particular read.
func (src Source) Parse(ctx context.Context, text string) (Loaded, error) {
	cfg, err := src.Platform.ParseContext(ctx, text)
	if err != nil {
		return Loaded{}, err
	}
	return src.LoadParsed(ctx, text, cfg)
}

// LoadParsed compiles a decoded configuration and associates this observation
// with it. Cached syntax never supplies the source, member or observation time.
func (src Source) LoadParsed(ctx context.Context, text string, cfg *firemon.Config) (Loaded, error) {
	loaded, err := FromConfig(cfg)
	if err != nil {
		return Loaded{}, err
	}
	if err := ctx.Err(); err != nil {
		return Loaded{}, err
	}
	loaded.Raw, loaded.Host = text, src.Host
	if src.File != "" {
		loaded.Evidence.Source, loaded.Evidence.File = "file", src.File
	} else {
		loaded.Evidence.Source = "device"
		now := src.Now
		if now == nil {
			now = time.Now
		}
		loaded.Evidence.CollectedAt = now().UTC()
	}
	return loaded, nil
}
