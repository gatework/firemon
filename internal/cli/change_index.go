package cli

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/environment"
)

// External journals stay private. The public plan/attempt directory contains
// only identities, ownership and outcomes.
func (o *options) indexChange(cmd *cobra.Command, boundEnvironment, journal, plan, attempt, status string) error {
	layout := o.deps.layout()
	if layout.DataRoot() == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(cmd.Context()), 10*time.Second)
	defer cancel()
	name := cmp.Or(o.environmentName, boundEnvironment, layout.EnvironmentName(o.profile))
	if journal != filepath.Join(layout.ToolDir(name), "deploy") {
		path, err := environment.Path(layout.DataRoot(), name)
		if err != nil {
			return err
		}
		journal, err := filepath.Abs(journal)
		if err != nil {
			return fmt.Errorf("change journal: %w", err)
		}
		if err := saveJournal(ctx, path, name, journal, plan, attempt); err != nil {
			return err
		}
	}
	return environment.IndexChange(ctx, layout.DataRoot(), name, "firemon", plan, attempt, status)
}

func saveJournal(ctx context.Context, path, name, journal, plan, attempt string) error {
	db, err := environment.OpenWriter(ctx, path, name)
	if err != nil {
		return err
	}
	err = db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS firemon_journals(reference TEXT PRIMARY KEY, path TEXT NOT NULL)`); err != nil {
			return fmt.Errorf("change journal directory: %w", err)
		}
		for _, id := range []string{plan, attempt} {
			if id != "" {
				if _, err := tx.ExecContext(ctx, "INSERT INTO firemon_journals VALUES(?,?) ON CONFLICT(reference) DO NOTHING", id, journal); err != nil {
					return fmt.Errorf("change journal reference: %w", err)
				}
			}
		}
		return nil
	})
	return errors.Join(err, db.Close())
}

func (o *options) findJournal(cmd *cobra.Command, ref string) error {
	if cmd.Flags().Changed("journal") || !(isAttemptID(ref) || evidence.Digest(ref).Valid()) {
		return nil
	}
	layout := o.deps.layout()
	if layout.DataRoot() == "" {
		return nil
	}
	name := cmp.Or(o.environmentName, layout.EnvironmentName(o.profile))
	path, err := environment.Path(layout.DataRoot(), name)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	err = environment.Read(ctx, path, func(db *sql.DB) error {
		var exists bool
		if e := db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='firemon_journals')").Scan(&exists); e != nil {
			return fmt.Errorf("change journal directory: %w", e)
		}
		if !exists {
			return nil
		}
		var journal string
		e := db.QueryRowContext(ctx, "SELECT path FROM firemon_journals WHERE reference=?", ref).Scan(&journal)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return fmt.Errorf("change journal reference: %w", e)
		}
		if !filepath.IsAbs(journal) {
			return errors.New("invalid stored change journal path")
		}
		o.indexedJournal = journal
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
