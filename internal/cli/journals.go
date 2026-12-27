package cli

import (
	"cmp"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"

	"github.com/gatework/firemon/adapter/filestore"
)

func (o *options) journalEnvironment() filestore.JournalEnvironment {
	layout := o.deps.layout()
	return filestore.JournalEnvironment{Layout: layout, Name: cmp.Or(o.environmentName, layout.EnvironmentName(o.profile))}
}

func (o *options) selectJournal(cmd *cobra.Command) error {
	if cmd.Flags().Lookup("journal") == nil {
		return nil
	}
	if cmd.Name() != "change" && cmd.CommandPath() != "firemon order verify" && !o.cloudInput() && !cmd.Flags().Changed("journal") {
		return nil
	}
	return o.resolveJournal(cmd)
}

func (o *options) resolveJournal(cmd *cobra.Command) error {
	var ref string
	if cmd.Name() == "change" {
		ref = cmp.Or(stringFlag(cmd, "show"), stringFlag(cmd, "apply"), stringFlag(cmd, "verify"), stringFlag(cmd, "rollback-of"))
	}
	requested := bootstrap.VersionedDir(stringFlag(cmd, "journal"))
	selection, err := o.journalEnvironment().Resolve(cmd.Context(), requested, ref)
	if err != nil {
		return err
	}
	o.journals = selection
	if selection.Root() != selection.Active() && !historicalRead(cmd, o.snapshotID) {
		return &usageError{fmt.Errorf("%w: %s", filestore.ErrHistoricalJournal, selection.Active())}
	}
	return nil
}

func historicalRead(cmd *cobra.Command, snapshot string) bool {
	if cmd.Name() == "change" {
		action := changeAction(cmd)
		return action == "show" || action == "verify"
	}
	if cmd.CommandPath() == "firemon order verify" || cmd.Name() == "list" || cmd.Name() == "show" {
		return true
	}
	return snapshot != "" && cmd.Name() != "collect" && cmd.Name() != "import" && !cmd.Flags().Changed("plan-out")
}

func (o *options) bindJournal(cmd *cobra.Command) error {
	selected, err := o.journalEnvironment().Bind(cmd.Context(), o.changeJournal(cmd))
	if errors.Is(err, filestore.ErrHistoricalJournal) {
		return &usageError{err}
	}
	if err != nil {
		return err
	}
	o.journals = selected
	return nil
}
