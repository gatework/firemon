package access

import (
	"testing"

	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

func BenchmarkJoinTargetEvidence128(b *testing.B) {
	rows := make([]inventory.Trace, 128)
	for i := range rows {
		rows[i].Crossings = []inventory.Crossing{{
			Cluster: "edge", Paths: []query.Path{{From: "in", To: "out"}}, Crossed: []inventory.Part{{FromZone: "in"}}, Parts: []inventory.Part{{ToZone: "out"}},
		}}
	}
	b.ReportAllocs()
	for b.Loop() {
		var tr inventory.Trace
		index := make(map[string]int)
		for _, r := range rows {
			appendTargetTrace(&tr, index, r)
		}
		if len(tr.Crossings[0].Paths) != len(rows) {
			b.Fatal("lost paths")
		}
	}
}
