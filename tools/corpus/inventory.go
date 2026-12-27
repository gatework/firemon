package main

import (
	"context"
	"crypto/sha256"
	"maps"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/corpus"
	"github.com/gatework/firemon/platform"
)

type model struct {
	digest      [32]byte
	fingerprint string
	rules       int
}
type identity struct {
	addr     netip.Addr
	view     string
	platform string
}
type inventory map[identity]model

var addressSuffix = regexp.MustCompile(`[0-9]+(?:\.[0-9]+){3,}`)

// Pair unambiguous address/view keys only. No key or model hash is printed.
func member(path string) netip.Addr {
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	m := addressSuffix.FindAllString(name, -1)
	if len(m) != 1 {
		return netip.Addr{}
	}
	addr, _ := netip.ParseAddr(m[0])
	return addr
}

func inventoryOf(ctx context.Context, dir string, previous inventory) (map[string]int, inventory, string) {
	current := inventory{}
	files := map[[32]byte]bool{}
	models := map[string]bool{}
	counts := map[string]int{}
	stats, manifest := corpus.Scan(dir, func(f corpus.File) bool {
		digest := sha256.Sum256(f.Data)
		if files[digest] {
			counts["duplicate_files"]++
		}
		files[digest] = true
		vendor, err := firemon.ParseVendor(f.Platform)
		if err != nil {
			return false
		}
		pl, err := platform.For(vendor, platform.Options{})
		if err != nil {
			return false
		}
		views, err := pl.ParseViewsContext(ctx, string(f.Data))
		if err != nil || len(views) == 0 {
			return false
		}
		addr := member(f.Path)
		for _, cfg := range views {
			fw, err := firemon.Compile(cfg)
			if err != nil {
				return false
			}
			m := model{digest, fw.Fingerprint(), len(fw.Rules())}
			counts["rules"] += m.rules
			counts["views"]++
			if models[m.fingerprint] {
				counts["duplicate_models"]++
			}
			models[m.fingerprint] = true
			if !addr.IsValid() {
				counts["unidentified_views"]++
				continue
			}
			id := identity{addr, cfg.VirtualSystem, f.Platform}
			if _, found := current[id]; found {
				counts["ambiguous_views"]++
				m = model{}
			}
			current[id] = m
		}
		return true
	})
	maps.Copy(counts, stats)
	compareBatches(counts, current, previous)
	return counts, current, manifest
}

func compareBatches(counts map[string]int, current, previous inventory) {
	for id, m := range current {
		old, found := previous[id]
		if !found || m.fingerprint == "" || old.fingerprint == "" {
			continue
		}
		counts["paired_views"]++
		if m.digest == old.digest {
			counts["same_bytes"]++
		}
		if m.fingerprint != old.fingerprint {
			counts["changed_models"]++
			if m.rules == old.rules {
				counts["changed_same_rule_count"]++
			}
		}
	}
}
