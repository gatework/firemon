package cli

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/netops/v2/store/environment"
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
	path, err := environment.Path(layout.DatabaseTarget(name), name)
	if err != nil {
		return err
	}
	journal, err = (filestore.JournalEnvironment{Layout: layout, Name: name}).Reference(journal)
	if err != nil {
		return fmt.Errorf("change journal: %w", err)
	}
	if err := saveJournal(ctx, path, name, journal, plan, attempt); err != nil {
		return err
	}
	return environment.IndexChange(ctx, layout.DatabaseTarget(name), name, "firemon", plan, attempt, status)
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
				var saved string
				if err := tx.QueryRowContext(ctx, "SELECT path FROM firemon_journals WHERE reference=?", id).Scan(&saved); err != nil {
					return err
				}
				if saved != journal {
					return fmt.Errorf("change journal: conflicting evidence for %s", id)
				}
			}
		}
		return nil
	})
	return errors.Join(err, db.Close())
}
