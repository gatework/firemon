package paloalto_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/paloalto"
)

// TestCorpus parses every PAN-OS set-format configuration in the private
// directory named by FIREMON_CORPUS and prints aggregate counts only (TST-3).
func TestCorpus(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("FIREMON_CORPUS")
	if dir == "" {
		t.Skip("FIREMON_CORPUS not set")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal("corpus directory failures=1")
	}
	counts := map[string]int{"devices": 0, "failures": 0}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".txt" {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			counts["failures"]++
			continue
		}
		text := string(raw)
		if !strings.Contains(text, "\nset rulebase security rules ") {
			continue
		}
		counts["devices"]++
		if !checkCorpusConfig(text, counts) {
			counts["failures"]++
		}
	}
	t.Logf("corpus %v", counts)
	if counts["failures"] != 0 {
		t.Fail()
	} else if counts["devices"] == 0 {
		t.Skip("no matching firewall configuration")
	}
}

// A panic value or parser error can quote the configuration. Only the
// success flag and aggregate model counts cross the private check boundary.
func checkCorpusConfig(text string, counts map[string]int) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	cfg, err := paloalto.New(paloalto.Options{}).Parse(text)
	if err != nil {
		return false
	}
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
	return len(cfg.Rules) == distinctRules(text) && checkServicePorts(cfg, fw, counts)
}

// Reconstruct each declared TCP/UDP/SCTP service from the original port
// and source-port leaves, independently of the vendor parser's entries.
func checkServicePorts(cfg *firemon.Config, fw *firemon.Firewall, counts map[string]int) bool {
	for _, svc := range cfg.Services {
		lines := cfg.Source[firemon.SourceKey(firemon.SourceService, svc.Name)]
		local := slices.ContainsFunc(lines, func(l string) bool { return !strings.HasPrefix(l, "set shared ") })
		proto, src, dst := "", "any", ""
		for _, l := range lines {
			if local && strings.HasPrefix(l, "set shared ") {
				continue
			}
			_, tail, ok := strings.Cut(l, " service "+svc.Name+" protocol ")
			if !ok {
				_, tail, ok = strings.Cut(l, " service \""+svc.Name+"\" protocol ")
			}
			f := strings.Fields(tail)
			if !ok || len(f) < 3 {
				continue
			}
			proto = f[0]
			for i := 1; i+1 < len(f); i += 2 {
				switch f[i] {
				case "port":
					dst = f[i+1]
				case "source-port":
					src = f[i+1]
				}
			}
		}
		if dst == "" {
			continue
		}
		var want traffic.ServiceSet
		for s := range strings.SplitSeq(src, ",") {
			for d := range strings.SplitSeq(dst, ",") {
				tuple, err := traffic.ParseServiceSet(proto + "/" + d + "<-" + s)
				if err != nil {
					return false
				}
				want = want.Union(tuple)
			}
		}
		counts["service_port_sets_checked"]++
		if src != "any" {
			counts["service_source_ports_checked"]++
		}
		got, exact := fw.Service(svc.Name)
		if !exact || !got.Equal(want) {
			return false
		}
	}
	return true
}

// distinctRules counts security rule names independently of the parser.
func distinctRules(text string) int {
	seen := map[string]bool{}
	for line := range strings.Lines(text) {
		rest, ok := strings.CutPrefix(line, "set rulebase security rules ")
		if !ok {
			continue
		}
		name := strings.Fields(rest)[0]
		if strings.HasPrefix(rest, `"`) {
			name, _, _ = strings.Cut(rest[1:], `"`)
		}
		seen[name] = true
	}
	return len(seen)
}
