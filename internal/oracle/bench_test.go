package oracle_test

import (
	"testing"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// BenchmarkWide_Corpus measures the widest requests on every device of the
// private corpus: any to any on every port, queried and then designed with
// an override, the shape that once took minutes. Aggregate counts only
// (TST-3). Run with FIREMON_CORPUS set.
func BenchmarkWide_Corpus(b *testing.B) {
	var devices []device
	checkCorpus(b, func(d device, _ corpusCounts) bool {
		devices = append(devices, d)
		return true
	})
	if b.Failed() {
		return
	}
	svc, _ := traffic.ParseServiceSet("tcp/1-65535")
	in := design.Intent{Src: traffic.AnyAddress(), Dst: traffic.AnyAddress(), Service: svc, Override: true}
	now := func() time.Time { return at }
	b.Run("query", func(b *testing.B) {
		for b.Loop() {
			for _, d := range devices {
				if _, err := query.New(d.fw, query.Options{Now: now}).Query(query.Request{Src: in.Src, Dst: in.Dst, Service: svc}); err != nil {
					b.Fatal("benchmark operation failures=1")
				}
			}
		}
	})
	b.Run("block", func(b *testing.B) {
		for b.Loop() {
			for _, d := range devices {
				if _, err := design.New(d.fw, design.Options{Now: now}).PlanBlock(design.Intent{Dst: in.Dst, Service: svc}); err != nil {
					b.Fatal("benchmark operation failures=1")
				}
			}
		}
	})
}
