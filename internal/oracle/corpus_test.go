package oracle_test

import (
	"testing"

	"github.com/gatework/firemon/internal/corpus"
)

type corpusCounts = map[string]int

func checkCorpus(tb testing.TB, check func(device, corpusCounts) bool) {
	tb.Helper()
	corpus.Check(tb, func(f corpus.File, c map[string]int) bool {
		ds, recognized, err := parseDevices(tb.Context(), f.Data)
		if err != nil || !recognized || len(ds) == 0 {
			c["read_or_parse_errors"]++
			return false
		}
		ok := true
		for _, d := range ds {
			c["views"]++
			if !check(d, c) {
				c["failed_views"]++
				ok = false
			}
		}
		return ok
	})
}
