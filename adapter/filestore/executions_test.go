package filestore_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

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
			t.Cleanup(func() { _ = log.Close() })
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
			j, err := openTestExecutions(t, dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = j.Close() })
			got, found, err := j.Receipt(t.Context(), id)
			if found == tc.other || !found && err != nil || found && (!errors.Is(err, deploy.ErrUnconfirmedExecution) || !got.Previous || !got.Record.Sent() || got.Record.Status != apply.StatusUncertain || got.Record.Identity.PlanID != tc.key) {
				t.Fatalf("historical record %+v, found %t, %v", got, found, err)
			}
		})
	}
}

// A previous CLI may have used JSON for a batch even when the current
// deployment history is SQLite. A missing database is not proof of no write.
func TestExecutions_ReadsPriorJSONBatch(t *testing.T) {
	t.Parallel()
	ctx, dir := t.Context(), t.TempDir()
	id := apply.Identity{
		PlanID: "firemon-current", PlanDigest: evidence.DigestString("command"), Baseline: evidence.DigestString("baseline"),
		Device: device.Device{ID: "192.0.2.5", Mgmt: netip.MustParseAddr("192.0.2.5"), Platform: "hillstone"},
	}
	batch, err := store.NewBatch(dir, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	legacy := id
	legacy.PlanID = "firemon-" + string(id.PlanDigest)[:16]
	legacy.Device.ID = "old-inventory-name"
	r := apply.Record{Identity: legacy, Status: apply.StatusUncertain, Acked: 1}
	key := "executions/" + store.Name(legacy.PlanID) + "/" + store.Name(legacy.Device.ID) + ".json"
	if _, err := batch.WriteJSON(ctx, key, r); err != nil {
		t.Fatal(err)
	}
	j, err := openTestExecutions(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	got, found, err := j.Receipt(ctx, id)
	if !found || !errors.Is(err, deploy.ErrUnconfirmedExecution) || !got.Previous || !got.Record.Sent() {
		t.Fatalf("prior JSON batch ignored: found %t, err %v", found, err)
	}
}

func TestHistoryChecksJSONBeforeAnotherApproval(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name                 string
		batch, sqlite, other bool
	}{
		{name: "root alongside SQLite", sqlite: true},
		{name: "timestamped batch", batch: true},
		{name: "batch alongside SQLite", batch: true, sqlite: true},
		{name: "another device", batch: true, other: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, dir := t.Context(), t.TempDir()
			files, err := store.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if tc.batch {
				files, err = store.NewBatch(dir, time.Unix(0, 0))
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.sqlite {
				db, err := journal.Open(files.Root(), nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			host := netip.MustParseAddr("192.0.2.5")
			legacy := device.Device{ID: "previous-name", Mgmt: host, Platform: "hillstone"}
			if tc.other {
				legacy.Mgmt = netip.MustParseAddr("192.0.2.6")
			}
			id := apply.Identity{PlanID: "firemon-old", PlanDigest: evidence.DigestString("old command"), Baseline: evidence.DigestString("old baseline"), Device: legacy}
			rec := apply.Record{Identity: id, Status: apply.StatusUncertain, Acked: 1}
			key := "executions/" + store.Name(id.PlanID) + "/" + store.Name(legacy.ID) + ".json"
			if _, err := files.WriteJSON(ctx, key, rec); err != nil {
				t.Fatal(err)
			}
			j, err := openTestExecutions(t, dir)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			at, err := j.Begin(ctx, deploy.Attempt{Plan: string(evidence.DigestString("new approval")), Operation: "apply"}, host)
			if err != nil {
				t.Fatal(err)
			}
			defer at.Close()
			_, unlock, err := at.Lock(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			for range 2 {
				err := at.CheckHistory(ctx)
				if tc.other && err != nil || !tc.other && !errors.Is(err, deploy.ErrUnconfirmedExecution) {
					t.Fatalf("history before new approval: %v", err)
				}
			}
		})
	}
}

func openTestExecutions(t *testing.T, root string) (*filestore.Executions, error) {
	t.Helper()
	j, err := testJournalEnvironment(t).Bind(t.Context(), root)
	if err != nil {
		return nil, err
	}
	return j.OpenExecutions()
}
