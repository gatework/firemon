package filestore_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
)

func TestExecutions_ReadsSentCommandJournals(t *testing.T) {
	t.Parallel()
	id := apply.Identity{
		PlanID: "firemon-current", PlanDigest: evidence.DigestString("command"), Baseline: evidence.DigestString("baseline"),
		Device: device.Device{ID: "192.0.2.5", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "hillstone"},
	}
	for _, tc := range []struct {
		name  string
		key   string
		other bool
		batch bool
		alias bool
	}{
		{"current record without receipt", id.PlanID, false, false, false},
		{"older command key", "firemon-" + string(id.PlanDigest)[:16], false, false, false},
		{"prior CLI timestamped batch", "firemon-" + string(id.PlanDigest)[:16], false, true, false},
		{"identical commands under a different baseline", "firemon-" + string(id.PlanDigest)[:16], true, true, false},
		{"older inventory alias", id.PlanID, false, false, true},
		{"older alias in a batch", "firemon-" + string(id.PlanDigest)[:16], false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			location := dir
			if tc.batch {
				// Two invocations in the same second used suffixed directories.
				for range 2 {
					b, err := store.NewBatch(dir, time.Unix(0, 0))
					if err != nil {
						t.Fatal(err)
					}
					location = b.Root()
				}
			}
			log, err := journal.Open(location, nil)
			if err != nil {
				t.Fatal(err)
			}
			old := id
			old.PlanID = tc.key
			if tc.alias {
				old.Device.ID = "old-inventory-name"
			}
			if tc.other {
				old.Baseline = evidence.DigestString("another baseline")
			}
			index := 1
			r := apply.Record{Identity: old, Status: apply.StatusUncertain, Acked: 1, Pending: &index}
			if err := log.Execution(old.PlanID, old.Device.ID).Write(t.Context(), r); err != nil {
				t.Fatal(err)
			}
			j, err := filestore.OpenExecutions(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, found, err := j.Receipt(t.Context(), id)
			if found == tc.other || !found && err != nil || found && (!errors.Is(err, deploy.ErrUnconfirmedExecution) || !got.Previous || !got.Record.Sent() || got.Record.Status != apply.StatusUncertain || got.Record.Identity.PlanID != tc.key) {
				t.Fatalf("historical record %+v, found %t, %v", got, found, err)
			}
		})
	}
}
