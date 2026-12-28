package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
)

func TestBatchInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(file, []byte(`["/offline/first","/offline/second"]`), 0600); err != nil {
		t.Fatal(err)
	}
	if d, err := directories("", file); err != nil || len(d) != 2 || d[1] != "/offline/second" {
		t.Fatal("manifest order")
	}
	if _, err := directories(dir, file); err == nil {
		t.Fatal("ambiguous input")
	}
	if _, err := directories("", ""); err == nil {
		t.Fatal("empty input")
	}
	if err := os.WriteFile(file, []byte(`["relative"]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := directories("", file); err == nil {
		t.Fatal("relative input")
	}
}

func replaySample() (map[string]*stage, map[string]int) {
	stages := map[string]*stage{}
	for _, c := range suites {
		stages[c.name] = &stage{Status: "pass", Counts: map[string]int{"devices": 1, "views": 1, c.metric: 1}}
	}
	stats := map[string]int{"devices": 1, "hillstone": 1, "views": 1, "rules": 1}
	stages["hillstone"].Counts["rules"] = 1
	stages["equivalence"].Counts["candidates"] = 1
	stages["paloalto"] = &stage{Status: "skip"}
	p := stages["policy"].Counts
	p["rules_sampled"], p["packets"], p["agreed_ipv4"] = 1, 1, 1
	return stages, stats
}

func TestReplayRedactionAndCoverage(t *testing.T) {
	t.Parallel()
	stages, stats := replaySample()
	stages["policy"] = &stage{}
	data := `{"Action":"output","Package":"github.com/gatework/firemon/internal/oracle","Test":"TestOracle_Corpus","Output":"private configuration"}
{"Action":"output","Package":"github.com/gatework/firemon/internal/oracle","Test":"TestOracle_Corpus","Output":"  oracle_test.go:42: corpus {\"devices\":1,\"agreed\":5}\n"}
{"Action":"pass","Package":"github.com/gatework/firemon/internal/oracle","Test":"TestOracle_Corpus","Elapsed":0.2}
`
	if !decode(strings.NewReader(data), stages) || stages["policy"].Counts["agreed"] != 5 {
		t.Fatal("counting")
	}
	p := stages["policy"].Counts
	p["views"], p["rules_sampled"], p["packets"], p["agreed_ipv4"] = 1, 1, 5, 5
	stages["nat"].Counts["nat_entries"] = 0
	if !validate(stages, stats) || stages["nat"].Status != "uncovered" || stages["paloalto"].Status != "not_applicable" {
		t.Fatal("coverage classification")
	}
	b, err := json.Marshal(stages)
	if err != nil || strings.Contains(string(b), "private") {
		t.Fatal("output must contain aggregate metrics only")
	}
}

func TestReplaySourceTranslation(t *testing.T) {
	t.Parallel()
	stages, stats := replaySample()
	stages["nat"].Counts["nat_entries"] = 0
	stages["nat"].Counts["snat_entries"] = 1
	if !validate(stages, stats) || stages["nat"].Status != "pass" {
		t.Fatal("source translation alone provides NAT coverage")
	}
}

func TestReplayRejectsPartialResults(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ stage, metric string }{
		{"policy", "devices"},
		{"policy", "packets"},
		{"policy", "rules_sampled"},
		{"hillstone", "rules"},
		{"cli", "rules"},
		{"cli", "migration_reviews"},
		{"translation", "artifacts"},
		{"snapshot", "views"},
		{"equivalence", "candidates"},
	} {
		t.Run(tc.stage+"/"+tc.metric, func(t *testing.T) {
			t.Parallel()
			stages, stats := replaySample()
			stages[tc.stage].Counts[tc.metric]++
			if validate(stages, stats) {
				t.Fatal("inconsistent totals accepted")
			}
		})
	}
}

func TestBatchPairing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "edge-192.0.2.1.txt")
	makeBatch := func(action string, prev inventory) (map[string]int, inventory) {
		t.Helper()
		const rule = "set rulebase security rules access "
		if err := os.WriteFile(path, []byte(rule+"source any\n"+rule+"destination any\n"+rule+"action "+action+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		stats, inv, _ := inventoryOf(t.Context(), dir, prev)
		return stats, inv
	}
	_, a := makeBatch("allow", nil)
	b, _ := makeBatch("deny", a)
	if b["changed_same_rule_count"] != 1 || b["paired_views"] != 1 || b["same_bytes"] != 0 {
		t.Fatalf("missing change with constant rule count %v", b)
	}
	if err := os.WriteFile(filepath.Join(dir, "other-192.0.2.1.txt"), []byte("set rulebase security rules b action deny\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, _ := makeBatch("deny", a)
	if c["paired_views"] != 0 || c["ambiguous_views"] != 1 {
		t.Fatal("ambiguous identity paired")
	}
}

func TestManagedBuildDir(t *testing.T) {
	t.Parallel()
	env := bootstrap.Env{App: "firemon", Environ: map[string]string{"GATEWORK_HOME": t.TempDir(), "GATEWORK_ENVIRONMENT": "lab"}}
	if _, err := buildDir(env); err == nil {
		t.Fatal("unprovisioned installation fell back to system temp")
	}
	dir := env.TempDir("lab")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, err := buildDir(env)
	if err != nil || filepath.Dir(path) != dir {
		t.Fatal(path, err)
	}
	if err = os.Rename(dir, dir+"-saved"); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	if _, err := buildDir(env); err == nil {
		t.Fatal("symlink accepted")
	}
}
