package workflow

import (
	"sync"
	"testing"
	"time"

	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func TestCloudSnapshotIdentitiesAndPublicationOrder(t *testing.T) {
	root, _, plan := cloudScenario(t)
	older := plan.Baseline
	newer := older
	newer.ObservedAt = older.ObservedAt.Add(time.Minute)
	ctx := t.Context()
	var writes sync.WaitGroup
	for _, s := range []v.Snapshot{newer, older, newer} {
		writes.Go(func() {
			if _, err := StoreCloudSnapshot(ctx, root, s); err != nil {
				t.Errorf("store observation: %v", err)
			}
		})
	}
	writes.Wait()
	target := older.Target
	refs, err := CloudSnapshots(ctx, root, target)
	if err != nil || len(refs) != 2 {
		t.Fatalf("observations %+v %v", refs, err)
	}
	if !refs[0].ObservedAt.Equal(newer.ObservedAt) || refs[0].ID == refs[1].ID || refs[0].Fingerprint != refs[1].Fingerprint {
		t.Fatalf("observation identities and configuration state: %+v", refs)
	}
	fixed, err := LoadFixedCloudSnapshot(ctx, root, target, refs[1].ID)
	if err != nil || !fixed.ObservedAt.Equal(older.ObservedAt) {
		t.Fatalf("historical observation: %+v %v", fixed, err)
	}
	latest, err := LoadCloudSnapshot(ctx, root, target)
	if err != nil || !latest.ObservedAt.Equal(newer.ObservedAt) {
		t.Fatalf("latest: %+v %v", latest, err)
	}
	foreign := target
	foreign.AccountID = "9002"
	if _, err := LoadFixedCloudSnapshot(ctx, root, foreign, refs[1].ID); err == nil {
		t.Fatal("cross-account observation accepted")
	}
	contradiction := newer
	contradiction.Protected = false
	if _, err := StoreCloudSnapshot(ctx, root, contradiction); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, target); err == nil {
		t.Fatal("selected one of two conflicting observations at the same instant")
	}
}
