package filestore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/gatework/firemon"
)

// parserVersion changes when vendor decoding changes independently of the model.
const parserVersion = 1
const parsedDir = ".parsed"

// Parsed reuses a vendor's parsed Config across processes. It takes the exact
// bytes and parser inputs for this read. Device identity and observation times
// belong to the caller. An unavailable derived cache leaves parsing usable.
func Parsed(ctx context.Context, root string, files Files, vendor firemon.Vendor, zone string, book firemon.ServiceBook, raw string,
	parse func(context.Context, string) (*firemon.Config, error),
) (*firemon.Config, error) {
	zoneKey := parserZoneKey(zone)
	if root == "" || zoneKey == "" {
		return parse(ctx, raw)
	}
	inputs, err := json.Marshal([]any{"vendor", parserVersion, firemon.ModelVersion, ruleSourceVersion, vendor, zoneKey, book, digest([]byte(raw))})
	if err != nil {
		return parse(ctx, raw)
	}
	key := digest(inputs)
	if err := files.PrepareDirectory(root); err != nil {
		return parse(ctx, raw)
	}
	dir := filepath.Join(root, parsedDir)
	if err := files.PrepareDirectory(dir); err != nil {
		return parse(ctx, raw)
	}
	if cfg := readParsed(ctx, files, dir, key); cfg != nil && cfg.Vendor == vendor {
		return cfg, nil
	}
	lock, err := files.Lock(ctx, filepath.Join(dir, key+".lock"))
	if err != nil {
		if cancelled := ctx.Err(); cancelled != nil {
			return nil, fmt.Errorf("filestore: parse cancelled: %w", cancelled)
		}
		return parse(ctx, raw)
	}
	defer lock.Close()
	if cfg := readParsed(ctx, files, dir, key); cfg != nil && cfg.Vendor == vendor {
		return cfg, nil
	}
	cfg, err := parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	writeParsed(ctx, files, dir, key, cfg)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("filestore: parse cancelled: %w", err)
	}
	return cfg, nil
}

// A Local fallback can refer to different zone rules across CLI invocations.
func parserZoneKey(zone string) string {
	if zone != "Local" {
		return zone
	}
	if tz, set := os.LookupEnv("TZ"); set {
		if filepath.IsAbs(tz) || len(tz) > 0 && tz[0] == ':' {
			return ""
		}
		return "Local:TZ=" + tz
	}
	body, err := os.ReadFile("/etc/localtime")
	if err != nil {
		return ""
	}
	return "Local:" + digest(body)
}

// The private derived record binds its lookup key and the complete serialized
// Config (including native source and diagnostics) before decoding it.
func readParsed(ctx context.Context, files Files, dir, key string) *firemon.Config {
	body, err := files.Read(ctx, filepath.Join(dir, key+".config"), maxFile)
	if err != nil || len(body) < 129 || body[128] != '\n' ||
		!bytes.Equal(body[:64], []byte(key)) || string(body[64:128]) != digest(body[129:]) {
		return nil
	}
	var cfg firemon.Config
	if json.Unmarshal(body[129:], &cfg) != nil || restoreZone(&cfg) != nil {
		return nil
	}
	return &cfg
}

func writeParsed(ctx context.Context, files Files, dir, key string, cfg *firemon.Config) {
	body, err := json.Marshal(cfg)
	if err != nil || len(body) > maxFile-129 {
		return
	}
	header := key + digest(body) + "\n"
	record := make([]byte, 0, len(header)+len(body))
	record = append(record, header...)
	record = append(record, body...)
	_ = files.Write(ctx, filepath.Join(dir, key+".config"), record)
}

// recovered loads a model derived from this exact archived generation. The
// archive and its provenance are never republished by a read-only query.
func (s *Store) recovered(ctx context.Context, m *manifest, original []byte) (Snapshot, bool) {
	zone := parserZoneKey(m.TimeZone)
	if zone == "" || m.Raw == "" {
		return Snapshot{}, false
	}
	// Hash the bytes actually read as old manifests need not name hashes.
	key, err := json.Marshal([]any{"recovery", parserVersion, firemon.ModelVersion, ruleSourceVersion, zone, m.TimeZoneFallback, m.Vendor, m.Model, m.Fingerprint, digest(original), digest([]byte(m.Raw))})
	if err != nil {
		return Snapshot{}, false
	}
	m.recoveryKey = digest(key)
	dir := filepath.Join(s.root, parsedDir)
	if err := s.files.PrepareDirectory(dir); err != nil {
		return Snapshot{}, false
	}
	cfg := readParsed(ctx, s.files, dir, m.recoveryKey)
	if cfg == nil || cfg.Vendor != m.Vendor {
		return Snapshot{}, false
	}
	if m.Model == firemon.ModelVersion {
		// Only rule source was missing. Keep the model (including object
		// source and diagnostics) from the independently verified archive.
		if m.Config.Source == nil {
			m.Config.Source = make(map[string][]string)
		}
		for _, rule := range m.Config.Rules {
			k := firemon.SourceKey(firemon.SourceRule, rule.ID)
			if lines := cfg.Source[k]; len(lines) > 0 {
				m.Config.Source[k] = lines
			}
		}
		cfg = m.Config
	}
	cfg.TimeZoneFallback = m.TimeZoneFallback
	fw, err := firemon.Compile(cfg)
	if err != nil || (m.Model == firemon.ModelVersion && fw.Fingerprint() != m.Fingerprint) {
		return Snapshot{}, false
	}
	recovered := m.Snapshot
	recovered.Config, recovered.Firewall, recovered.Fingerprint = cfg, fw, fw.Fingerprint()
	recovered.Raw = ""
	return recovered, true
}

// RememberRecovery retains a verified reconstruction separately from the
// archived configuration. Only snapshots read for recovery carry a key.
func (s *Store) RememberRecovery(ctx context.Context, snap Snapshot) {
	if snap.recoveryKey == "" || snap.Config == nil {
		return
	}
	cfg := snap.Config
	if snap.Model == firemon.ModelVersion {
		cfg = &firemon.Config{Vendor: snap.Vendor, Source: make(map[string][]string)}
		for _, rule := range snap.Config.Rules {
			k := firemon.SourceKey(firemon.SourceRule, rule.ID)
			if lines := snap.Config.Source[k]; len(lines) > 0 {
				cfg.Source[k] = lines
			}
		}
	}
	writeParsed(ctx, s.files, filepath.Join(s.root, parsedDir), snap.recoveryKey, cfg)
}
