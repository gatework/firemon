package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gatework/netops/v2/store"

	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func TestCloudSnapshotIdentitiesAndPublicationOrder(t *testing.T) {
	root, _, plan := cloudScenario(t)
	older := plan.Baseline
	older.ObservedAt = older.ObservedAt.Add(-2 * time.Minute)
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

func TestCloudCollectHoldsAccountUntilPublication(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	target, ctx := p.Baseline.Target, t.Context()
	files, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	resume := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := CollectCloudSnapshot(ctx, root, target, func(ctx context.Context, target v.Target) (v.Snapshot, error) {
			s, err := api.Collect(ctx, target)
			close(started)
			<-resume
			return s, err
		})
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("collector never started: %v", err)
	}
	lock, err := files.Lock(ctx, cloudPendingPath(target.AccountID), 20*time.Millisecond)
	if err == nil {
		_ = lock.Close()
	}
	close(resume)
	if collectErr := <-done; collectErr != nil {
		t.Fatal(collectErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a writer could overlap a live observation: %v", err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, target); err != nil {
		t.Fatal(err)
	}
}

func TestCloudLatestRechecksAccountAndIndex(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	target, ctx := p.Baseline.Target, t.Context()
	if _, err := StoreCloudSnapshot(ctx, root, p.Baseline); err != nil {
		t.Fatal(err)
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	first, err := latestCloudRef(ctx, files, target)
	if err != nil {
		t.Fatal(err)
	}
	// Stop a reader after selection. The writer may finish before it resumes.
	if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCurrentCloudSnapshot(ctx, files, target, first); err == nil {
		t.Fatal("read a stale index across a completed write")
	}
	next, err := latestCloudRef(ctx, files, target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.WriteJSON(ctx, cloudPendingPath(target.AccountID), p.Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCurrentCloudSnapshot(ctx, files, target, next); err == nil {
		t.Fatal("read across pending marker publication")
	}
	if _, err := CollectCloudSnapshot(ctx, root, target, api.Collect); err == nil {
		t.Fatal("live collection crossed a pending account")
	}
	if _, err := StoreCloudSnapshot(ctx, root, api.live); err == nil {
		t.Fatal("import crossed a pending account")
	}
	if _, err := LoadFixedCloudSnapshot(ctx, root, target, first.ID); err != nil {
		t.Fatalf("lost fixed historical observation: %v", err)
	}
}

func TestCloudOfflineReadOnly(t *testing.T) {
	t.Parallel()
	root, _, p := cloudScenario(t)
	ctx := t.Context()
	if _, err := StoreCloudSnapshot(ctx, root, p.Baseline); err != nil {
		t.Fatal(err)
	}
	locks := filepath.Join(root, ".locks")
	if err := os.RemoveAll(locks); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, p.Baseline.Target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(locks); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("offline lookup created lock files: %v", err)
	}
}

func TestCloudTableRevisionInvalidatesAliases(t *testing.T) {
	t.Parallel()
	root, api, order := cloudScenario(t)
	ctx := t.Context()
	alias := order.Baseline
	alias.Target.ID = "same-table"
	alias.ObservedAt = alias.ObservedAt.Add(time.Hour)
	unrelated := order.Baseline
	unrelated.Target.Direction = "in"
	foreign := order.Baseline
	foreign.Target.AccountID = "other-account"
	for _, s := range []v.Snapshot{alias, unrelated, foreign} {
		if _, err := StoreCloudSnapshot(ctx, root, s); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := CloudSnapshots(ctx, root, alias.Target)
	if err != nil || len(refs) != 1 {
		t.Fatalf("alias history: %v %v", refs, err)
	}
	r, err := RunCloud(ctx, root, order.Digest, "apply", order.Digest, api)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, alias.Target); err == nil {
		t.Fatal("trusted old policy through another alias")
	}
	if _, err := LoadFixedCloudSnapshot(ctx, root, alias.Target, refs[0].ID); err != nil {
		t.Fatal(err)
	}
	for _, target := range []v.Target{order.Baseline.Target, unrelated.Target, foreign.Target} {
		if _, err := LoadCloudSnapshot(ctx, root, target); err != nil {
			t.Fatalf("fresh or independent table %v unavailable: %v", target, err)
		}
	}
	fresh := api.live
	fresh.Target = alias.Target
	fresh.ObservedAt = time.Now().UTC()
	if _, err := StoreCloudSnapshot(ctx, root, fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := RunCloud(ctx, root, r.ID, "verify", "", api); err != nil {
		t.Fatal(err)
	}
	if s, err := LoadCloudSnapshot(ctx, root, alias.Target); err != nil || len(s.Rules) != 1 {
		t.Fatalf("verification invalidated fresh observation: %v", err)
	}
	undo, err := PlanCloudRollback(ctx, root, order.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, alias.Target); err == nil {
		t.Fatal("trusted old policy after rollback")
	}
}

func TestCloudSharedBookInvalidatesOtherTables(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	other := p.Baseline
	other.Target.Direction = "in"
	if _, err := StoreCloudSnapshot(ctx, root, other); err != nil {
		t.Fatal(err)
	}
	script, err := v.ParseScript(p.Forward)
	if err != nil {
		t.Fatal(err)
	}
	rule := script.Operations[0].Rule
	book := v.Book{Name: "web", Type: "port", Description: "HTTPS", Members: []string{rule.DestPort}}
	rule.DestPort, rule.DestPortType, rule.DestPortGroup = "", "group", book.Name
	create := v.Operation{Verb: "create", Kind: "book", Ref: "https", Book: &book}
	script.Operations = append([]v.Operation{create}, script.Operations...)
	p, err = SealCloud(ctx, root, p.Baseline, p.Intent, script)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err != nil {
		t.Fatal(err)
	}
	if api.writes != 2 {
		t.Fatalf("expected a created book followed by a policy, got %d writes", api.writes)
	}
	if _, err := LoadCloudSnapshot(ctx, root, other.Target); err == nil {
		t.Fatal("trusted cache predating shared object change")
	}
}

func TestFutureImportDoesNotShadowCurrentPolicy(t *testing.T) {
	ctx := t.Context()
	root, api, p := cloudScenario(t)
	future := p.Baseline
	future.ObservedAt = future.ObservedAt.Add(time.Hour)
	if _, err := StoreCloudSnapshot(ctx, root, future); err != nil {
		t.Fatal(err)
	}
	refs, err := CloudSnapshots(ctx, root, future.Target)
	if err != nil || len(refs) != 1 || !refs[0].FixedOnly {
		t.Fatalf("clock skew not recorded at import: %+v err=%v", refs, err)
	}
	if _, err := LoadFixedCloudSnapshot(ctx, root, future.Target, refs[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, future.Target); err == nil {
		t.Fatal("future observation selected as latest")
	}
	current, err := CollectCloudSnapshot(ctx, root, future.Target, api.Collect)
	if err != nil {
		t.Fatal(err)
	}
	got, err := LoadCloudSnapshot(ctx, root, future.Target)
	if err != nil || !got.ObservedAt.Equal(current.ObservedAt) {
		t.Fatalf("current observation shadowed: got %v, err=%v", got.ObservedAt, err)
	}
}
