package filestore_test

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/environment"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
)

func testJournalEnvironment(t *testing.T) filestore.JournalEnvironment {
	t.Helper()
	return filestore.JournalEnvironment{Layout: bootstrap.Env{App: "firemon", Home: t.TempDir(), Environ: map[string]string{"GATEWORK_DATA_HOME": t.TempDir()}}, Name: "lab"}
}

func TestJournalEnvironmentPinsOneWriter(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	e := testJournalEnvironment(t)
	first, err := e.Resolve(ctx, "", "")
	if err != nil || first.Active() != filepath.Join(e.Layout.ToolDir(e.Name), "deploy") {
		t.Fatal(first, err)
	}
	if _, err = os.Stat(e.Layout.ToolDir(e.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lookup created a journal: %v", err)
	}
	roots := []string{bootstrap.VersionedDir(t.TempDir()), bootstrap.VersionedDir(t.TempDir())}
	results := make(chan error, len(roots))
	for _, root := range roots {
		go func() { _, err := e.Bind(ctx, root); results <- err }()
	}
	var accepted, refused int
	for range roots {
		if err := <-results; err == nil {
			accepted++
		} else if errors.Is(err, filestore.ErrHistoricalJournal) {
			refused++
		} else {
			t.Fatal(err)
		}
	}
	if accepted != 1 || refused != 1 {
		t.Fatalf("accepted %d refused %d", accepted, refused)
	}
	active, err := e.Bind(ctx, "")
	if err != nil || active.Root() != active.Active() || active.Root() != roots[0] && active.Root() != roots[1] {
		t.Fatal(active, err)
	}
	if err := os.RemoveAll(active.Root()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Bind(ctx, ""); err == nil {
		t.Fatal("lost active journal was silently recreated")
	}
}

func TestJournalEnvironmentRecoversExternalRoots(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	e := testJournalEnvironment(t)
	selected, err := e.Bind(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	old := t.TempDir()
	path, err := environment.Path(e.Layout.DataRoot(), e.Name)
	if err != nil {
		t.Fatal(err)
	}
	db, err := environment.OpenWriter(ctx, path, e.Name)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE firemon_journals(reference TEXT PRIMARY KEY, path TEXT NOT NULL)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO firemon_journals VALUES(?,?)", "original", old)
		return err
	})
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	if err := selected.Recheck(ctx); err == nil {
		t.Fatal("stale SDK handle missed newly indexed root")
	}
	previous, err := e.Resolve(ctx, "", "original")
	if err != nil || previous.Root() != old || previous.Active() != selected.Root() {
		t.Fatal(previous, err)
	}
	host := netip.MustParseAddr("192.0.2.1")
	initial := deploy.Attempt{Operation: "apply", Plan: string(evidence.DigestString("new"))}
	oldExec, err := previous.OpenExecutions()
	if err != nil {
		t.Fatal(err)
	}
	defer oldExec.Close()
	if _, err := oldExec.Begin(ctx, initial, host); !errors.Is(err, filestore.ErrHistoricalJournal) {
		t.Fatalf("historical journal accepted write: %v", err)
	}
	files, err := store.OpenExisting(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := files.WriteJSON(ctx, "pending/"+store.Name(host.String()), "original"); err != nil {
		t.Fatal(err)
	}
	current, err := e.Bind(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	j, err := current.OpenExecutions()
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	log, err := j.Begin(ctx, initial, host)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	_, release, err := log.Lock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := log.CheckHistory(ctx); !errors.Is(err, deploy.ErrUnconfirmedExecution) {
		t.Fatalf("ignored pending historical execution: %v", err)
	}
	verify, err := oldExec.Begin(ctx, deploy.Attempt{Operation: "verify", Source: "original", Plan: initial.Plan}, host)
	if err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	_, unlock, err := verify.Lock(wait)
	cancel()
	if unlock != nil {
		_ = unlock()
	}
	if closeErr := verify.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("historical verification did not share current member lock: %v", err)
	}
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Bind(ctx, ""); err == nil {
		t.Fatal("missing historical directory ignored")
	}
}

func TestResolvedJournalDoesNotAuthorizeWrites(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	e := testJournalEnvironment(t)
	bound, err := e.Bind(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	inspection, err := e.Resolve(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Writable() || bound.Root() != inspection.Root() {
		t.Fatalf("unexpected inspection permissions: %+v", inspection)
	}
	j, err := inspection.OpenExecutions()
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if _, err := j.Begin(ctx, deploy.Attempt{Operation: "apply", Plan: string(evidence.DigestString("apply"))}, netip.MustParseAddr("192.0.2.1")); !errors.Is(err, filestore.ErrHistoricalJournal) {
		t.Fatal(err)
	}
	if err := j.SaveReceipt(ctx, deploy.Receipt{}); !errors.Is(err, filestore.ErrHistoricalJournal) {
		t.Fatal(err)
	}
	if err := os.RemoveAll(bound.Root()); err != nil {
		t.Fatal(err)
	}
	if _, err := bound.OpenExecutions(); err == nil {
		t.Fatal("opening a stale handle recreated a lost journal")
	}
}
