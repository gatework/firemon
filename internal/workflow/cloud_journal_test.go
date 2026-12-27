package workflow

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/firemon/adapter/filestore"
)

func cloudTestEnvironment(root string) filestore.JournalEnvironment {
	return filestore.JournalEnvironment{Layout: bootstrap.Env{App: "firemon", Home: root, Environ: map[string]string{"GATEWORK_DATA_HOME": filepath.Join(root, "test-data")}}, Name: "lab"}
}

func RunCloud(ctx context.Context, root, ref, action, confirm string, api CloudAPI) (CloudResult, error) {
	return RunCloudWithClient(ctx, root, ref, action, confirm, func() (CloudAPI, error) { return api, nil })
}

func RunCloudWithClient(ctx context.Context, root, ref, action, confirm string, open func() (CloudAPI, error)) (CloudResult, error) {
	j, err := cloudTestEnvironment(root).Bind(ctx, root)
	if err != nil {
		return CloudResult{}, err
	}
	return RunJournalCloud(ctx, j, ref, action, confirm, open)
}

func TestCloudJournalPendingAndOriginalVerification(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	env := cloudTestEnvironment(root)
	if _, err := env.Bind(ctx, root); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(env.Layout.ToolDir(env.Name), "deploy")
	old, err := store.Open(other)
	if err != nil {
		t.Fatal(err)
	}
	marker := cloudPendingPath(p.Baseline.Target.AccountID)
	if _, err := old.WriteJSON(ctx, marker, p.Digest); err != nil {
		t.Fatal(err)
	}
	selected, err := env.Bind(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	opened := false
	open := func() (CloudAPI, error) { opened = true; return api, nil }
	if _, err := RunJournalCloud(ctx, selected, p.Digest, "apply", p.Digest, open); err == nil || opened {
		t.Fatalf("ignored old marker: %v", err)
	}
	if err := old.Remove(marker); err != nil {
		t.Fatal(err)
	}
	first, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
	if err != nil {
		t.Fatal(err)
	}
	again, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
	if err != nil {
		t.Fatal(err)
	}
	current := cloudTestEnvironment(t.TempDir())
	if _, err := current.Bind(ctx, other); err != nil {
		t.Fatal(err)
	}
	selected, err = current.Resolve(ctx, root, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunJournalCloud(ctx, selected, p.Digest, "apply", p.Digest, open); !errors.Is(err, filestore.ErrHistoricalJournal) || opened {
		t.Fatal("historical write permitted", err)
	}
	if _, err := RunJournalCloud(ctx, selected, again.ID, "verify", "", open); !errors.Is(err, ErrCloudVerificationSource) || opened {
		t.Fatal("repeat accepted as source", err)
	}
	if _, err := old.WriteJSON(ctx, marker, p.Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := RunJournalCloud(ctx, selected, first.ID, "verify", "", open); err == nil || opened {
		t.Fatal("active pending marker ignored", err)
	}
	if err := old.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := RunJournalCloud(ctx, selected, first.ID, "verify", "", open); err != nil || !opened || api.writes != 1 {
		t.Fatal("historical verify", err, api.writes)
	}
}

func TestCloudDriftInvalidatesAliasesBeforeDispatch(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	alias := p.Baseline
	alias.Target.ID = "alias"
	if _, err := StoreCloudSnapshot(ctx, root, alias); err != nil {
		t.Fatal(err)
	}
	refs, err := CloudSnapshots(ctx, root, alias.Target)
	if err != nil || len(refs) != 1 {
		t.Fatal(refs, err)
	}
	api.live.Protected = false
	if _, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api); err == nil || api.writes != 0 {
		t.Fatal("drift accepted", err)
	}
	if _, err := LoadCloudSnapshot(ctx, root, alias.Target); err == nil {
		t.Fatal("stale alias remained current")
	}
	if _, err := LoadFixedCloudSnapshot(ctx, root, alias.Target, refs[0].ID); err != nil {
		t.Fatal(err)
	}
}

func TestCloudDetachedRollbackCannotConfirmOriginal(t *testing.T) {
	t.Parallel()
	root, api, p := cloudScenario(t)
	ctx := t.Context()
	first, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := RunCloud(ctx, root, first.ID, "verify", "", api); err != nil || r.DataPlane != "confirmed" {
		t.Fatal(r, err)
	}
	undo, err := PlanCloudRollback(ctx, root, p.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunCloud(ctx, root, undo.Digest, "rollback", undo.Digest, api); err != nil {
		t.Fatal(err)
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{reversePath(p.Digest), rollbackIndex(p.Digest)} {
		if err := files.Remove(path); err != nil {
			t.Fatal(err)
		}
		for _, digest := range []string{p.Digest, undo.Digest} {
			if _, err := CloudHistory(ctx, root, digest, ""); err == nil {
				t.Fatalf("trusted disconnected receipt %s after removing %s", digest, path)
			}
		}
	}
}
