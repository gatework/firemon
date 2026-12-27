package main

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
)

type stage struct {
	Status  string         `json:"status"`
	Seconds float64        `json:"seconds"`
	Counts  map[string]int `json:"counts"`
}

type suite struct{ name, pkg, test, metric string }

var suites = []suite{
	{"hillstone", "vendors/hillstone", "TestCorpus", "views"},
	{"paloalto", "vendors/paloalto", "TestCorpus", "views"},
	{"cli", "cmd/firemon", "TestBinary_Corpus", "rules"},
	{"snapshot", "internal/oracle", "TestSnapshotRoundTrip_Corpus", "views"},
	{"policy", "internal/oracle", "TestOracle_Corpus", "agreed"},
	{"inference", "internal/oracle", "TestInference_Corpus", "probes"},
	{"nat", "internal/oracle", "TestNATRoundTrip_Corpus", "nat_entries"},
	{"design", "internal/oracle", "TestDesignLoop_Corpus", "rollback_verified"},
	{"block", "internal/oracle", "TestBlockLoop_Corpus", "rollback_verified"},
	{"cleanup", "internal/oracle", "TestConvergeLoop_Corpus", "rollback_verified"},
	{"translation", "migrate", "TestCorpus", "artifacts"},
	{"equivalence", "internal/oracle", "TestMigrateLoop_Corpus", "same"},
}

func replay(ctx context.Context, bin, dir, manifest string, stats map[string]int) (map[string]*stage, bool) {
	cmd := exec.CommandContext(ctx, "go", "test", "-json", "-count=1", "-timeout=40m", "-run", "Corpus$", "./cmd/firemon", "./vendors/hillstone", "./vendors/paloalto", "./migrate", "./internal/oracle")
	cmd.Env = append(os.Environ(), "FIREMON_CORPUS="+dir, "FIREMON_BIN="+bin, "FIREMON_CORPUS_EXPECTED="+manifest)
	stages := make(map[string]*stage)
	for _, check := range suites {
		stages[check.name] = &stage{Status: "missing"}
	}
	output, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return stages, false
	}
	ok := decode(output, stages)
	if !ok {
		_, _ = io.Copy(io.Discard, output)
	}
	if cmd.Wait() != nil {
		ok = false
	}
	return stages, validate(stages, stats) && ok
}

// Ignore all command and diagnostic text except our strictly typed aggregate
// records. Child stdout can contain sensitive data even in a failing test.
func decode(r io.Reader, stages map[string]*stage) bool {
	dec := json.NewDecoder(r)
	for {
		var ev struct {
			Action, Package, Test, Output string
			Elapsed                       float64
		}
		if err := dec.Decode(&ev); err != nil {
			return err == io.EOF
		}
		for _, check := range suites {
			if ev.Package != "github.com/gatework/firemon/"+check.pkg || ev.Test != check.test {
				continue
			}
			s := stages[check.name]
			switch ev.Action {
			case "output":
				if _, payload, found := strings.Cut(ev.Output, ": corpus {"); found {
					if s.Counts != nil || json.Unmarshal([]byte("{"+payload), &s.Counts) != nil {
						return false
					}
				}
			case "pass", "fail", "skip":
				s.Seconds = ev.Elapsed
				s.Status = ev.Action
			}
		}
	}
}

func validate(stages map[string]*stage, stats map[string]int) bool {
	ok := stats["failures"] == 0 && stats["devices"] > 0
	for _, check := range suites {
		s := stages[check.name]
		expected := stats["devices"]
		if check.pkg == "vendors/"+check.name {
			expected = stats[check.name]
		}
		if expected == 0 && s.Status == "skip" {
			s.Status = "not_applicable"
			continue
		}
		if s.Status != "pass" || s.Counts == nil || s.Counts["devices"] != expected || s.Counts["failures"] != 0 {
			s.Status = "fail"
			ok = false
		} else if s.Counts[check.metric] == 0 && !(check.name == "nat" && s.Counts["snat_entries"] > 0) {
			s.Status = "uncovered"
		}
	}
	return ok && reconcile(stages, stats)
}

// A test may pass on a subset of the inventory. Reconcile the independent
// loaders and the coverage denominators before accepting the whole batch.
func reconcile(stages map[string]*stage, stats map[string]int) bool {
	ok := true
	require := func(name string, matches bool) {
		if !matches {
			stages[name].Status = "fail"
			stages[name].Counts["inconsistent_totals"]++
			ok = false
		}
	}
	stone, pan := stages["hillstone"].Counts, stages["paloalto"].Counts
	if stone["views"]+pan["views"] != stats["views"] || stone["rules"]+pan["rules"] != stats["rules"] {
		stats["inconsistent_native_totals"]++
		stats["failures"]++
		ok = false
	}
	for _, check := range suites {
		if check.pkg == "internal/oracle" || check.pkg == "migrate" {
			require(check.name, stages[check.name].Counts["views"] == stats["views"])
		}
	}
	cli, tr := stages["cli"].Counts, stages["translation"].Counts
	require("cli", cli["rules"] == stats["rules"])
	require("translation", tr["artifacts"]+tr["unsupported_scope"] == stats["devices"])
	if tr["unsupported_scope"] == 0 {
		require("cli", cli["migration_reviews"] == tr["needs_review"])
	}
	p := stages["policy"].Counts
	require("policy", p["rules_sampled"]+p["rules_empty"]+p["rules_ignored"] == stats["rules"])
	require("policy", p["packets"] == p["agreed"]+p["skipped"] && p["agreed"] == p["agreed_ipv4"]+p["agreed_ipv6"])
	e := stages["equivalence"].Counts
	require("equivalence", e["candidates"] == e["same"]+e["explained"]+e["source_indeterminate"])
	return ok
}
