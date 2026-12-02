package oracle_test

import (
	"os"
	"path/filepath"
	"testing"
)

// corpusCounts keys are fixed names of checks. A filename, parser error
// or failing packet never becomes part of the test output.
type corpusCounts map[string]int

func checkCorpus(tb testing.TB, check func(device, corpusCounts) bool) {
	tb.Helper()
	dir := os.Getenv("FIREMON_CORPUS")
	if dir == "" {
		tb.Skip("FIREMON_CORPUS not set")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		tb.Fatal("corpus directory failures=1")
	}
	counts := corpusCounts{"devices": 0, "failures": 0}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".txt" {
			continue
		}
		if !checkCorpusFile(filepath.Join(dir, entry.Name()), counts, check) {
			counts["failures"]++
		}
	}
	tb.Logf("corpus %v", counts)
	if counts["failures"] > 0 {
		tb.Fail()
	} else if counts["devices"] == 0 {
		tb.Skip("no firewall configuration in the corpus")
	}
}

func checkCorpusFile(path string, counts corpusCounts, check func(device, corpusCounts) bool) (ok bool) {
	defer func() {
		if recover() != nil {
			counts["panics"]++
			ok = false
		}
	}()
	d, recognized, err := readDevice(path)
	if recognized {
		counts["devices"]++
	}
	if err != nil {
		counts["read_or_parse_errors"]++
		return false
	}
	return !recognized || check(d, counts)
}
