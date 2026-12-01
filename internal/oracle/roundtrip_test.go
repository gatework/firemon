package oracle_test

import (
	"encoding/json"
	"testing"

	"github.com/gatework/firemon"
)

// TestSnapshotRoundTrip_Corpus checks that every configuration survives
// the JSON form snapshots are stored in.
func TestSnapshotRoundTrip_Corpus(t *testing.T) {
	t.Parallel()
	checkCorpus(t, func(d device, _ corpusCounts) bool {
		raw, err := json.Marshal(d.fw.Config())
		if err != nil {
			return false
		}
		var back firemon.Config
		if err := json.Unmarshal(raw, &back); err != nil {
			return false
		}
		fw, err := firemon.Compile(&back)
		return err == nil && fw.Fingerprint() == d.fw.Fingerprint()
	})
}
