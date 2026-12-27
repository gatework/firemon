package hillstone_test

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/corpus"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/hillstone"
)

// TestCorpus parses every StoneOS configuration in the private directory
// named by FIREMON_CORPUS and prints aggregate counts only (TST-3).
func TestCorpus(t *testing.T) {
	t.Parallel()
	corpus.CheckPlatform(t, "hillstone", func(f corpus.File, counts map[string]int) bool {
		text := string(f.Data)
		cfg, err := hillstone.New(hillstone.Options{}).ParseContext(t.Context(), text)
		if err != nil {
			return false
		}
		counts["views"]++
		return checkCorpusConfig(text, cfg, counts)
	})
}

func checkCorpusConfig(text string, cfg *firemon.Config, counts map[string]int) bool {
	fw, err := firemon.Compile(cfg)
	if err != nil {
		return false
	}
	for _, r := range fw.Rules() {
		if !r.Decidable() {
			counts["undecidable"]++
		}
	}
	counts["rules"] += len(cfg.Rules)
	counts["addresses"] += len(cfg.Addresses)
	counts["groups"] += len(cfg.AddressGroups)
	counts["services"] += len(cfg.Services)
	counts["routes"] += len(cfg.Routes)
	counts["interfaces"] += len(cfg.Interfaces)
	counts["nat"] += len(cfg.NATRules)
	counts["static"] += len(cfg.StaticMappings)
	counts["diagnostics"] += len(cfg.Diagnostics)
	counts["issues"] += len(fw.Issues())
	return len(cfg.Rules) == strings.Count("\n"+text, "\nrule id ")-strings.Count(text, "aggregate-type") && checkAddressExclusions(cfg, fw, counts)
}

// Check the excluded addresses against each expanded object, including
// groups that also have positive members. Only aggregate counts leave here.
func checkAddressExclusions(cfg *firemon.Config, fw *firemon.Firewall, counts map[string]int) bool {
	for key, lines := range cfg.Source {
		name, ok := strings.CutPrefix(key, firemon.SourceAddress+":")
		if !ok {
			continue
		}
		set, exact := fw.Address(name)
		for _, line := range lines {
			f := strings.Fields(line)
			if len(f) < 3 || f[0] != "exclude" {
				continue
			}
			if !exact {
				counts["unresolved_address_exclusions"]++
				continue
			}
			excluded, ok := rawExclusion(f[1:])
			if !ok || set.Overlaps(excluded) {
				return false
			}
			counts["address_exclusions_checked"]++
		}
	}
	return true
}

func rawExclusion(f []string) (traffic.AddressSet, bool) {
	switch {
	case f[0] == "range" && len(f) == 3:
		set, err := traffic.ParseAddressSet(f[1] + "-" + f[2])
		return set, err == nil
	case f[0] == "ip" && len(f) == 2:
		set, err := traffic.ParseAddressSet(f[1])
		return set, err == nil
	case f[0] == "ip" && len(f) == 3:
		ip, e1 := netip.ParseAddr(f[1])
		mask, e2 := netip.ParseAddr(f[2])
		ones, bits := net.IPMask(mask.AsSlice()).Size()
		if e1 == nil && e2 == nil && bits == ip.BitLen() {
			return traffic.NewAddressSet(netip.PrefixFrom(ip, ones)), true
		}
	}
	return traffic.AddressSet{}, false
}
