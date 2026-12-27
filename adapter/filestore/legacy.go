package filestore

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
)

// CheckHistory runs under the physical member lock, after the exact replay
// lookup but before requesting credentials. Older SDKs and batch journals
// could record a partial write without creating any pending marker. Check
// those files once per member. After cutover every writer must use Mark.
func (l *attemptLog) CheckHistory(ctx context.Context) error {
	for _, root := range l.history.history {
		other, err := OpenReceiptHistory(root)
		if err != nil {
			return err
		}
		pending, err := other.Pending(ctx, l.host)
		if err != nil {
			return err
		}
		if pending != "" {
			return unresolvedHistory(l.host.String(), root+" ("+pending+")")
		}
		prior := attemptLog{host: l.host, history: other}
		if err := prior.checkLegacy(ctx); err != nil {
			return err
		}
	}
	files := l.history.files
	key := "history-v1/" + store.Name(l.host.String()) + ".json"
	var checked netip.Addr
	if err := files.ReadJSON(ctx, key, 4096, &checked); err == nil {
		if checked != l.host {
			return errors.New("filestore: invalid history check identity")
		}
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err := l.checkLegacy(ctx); err != nil {
		return err
	}
	_, err := files.WriteJSON(ctx, key, l.host)
	return err
}

func (l *attemptLog) checkLegacy(ctx context.Context) error {
	files := l.history.files
	entries, err := files.List("")
	if err != nil {
		return err
	}
	plans, err := files.List("receipts")
	if err != nil {
		return err
	}
	member := firemon.ManagementID(l.host)
	for _, name := range plans {
		if !strings.HasPrefix(name, "firemon-") {
			continue
		}
		key := path.Join("receipts", name)
		receipts, err := deviceRecords(ctx, files, key, "", member, func(r deploy.Receipt) apply.Identity { return r.Record.Identity })
		if err != nil {
			return err
		}
		for _, r := range receipts {
			if r.Origin == "" && r.MayHaveWritten() && !legacySettled(r) {
				return unresolvedHistory(member, key)
			}
		}
	}
	if err := l.checkCommands(ctx, ""); err != nil {
		return err
	}
	for _, name := range entries {
		if batchDirectory.MatchString(name) {
			if err := l.checkCommands(ctx, name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (l *attemptLog) checkCommands(ctx context.Context, batch string) (err error) {
	if err := l.checkJSONCommands(ctx, batch); err != nil {
		return err
	}
	log, err := journal.OpenExisting(ctx, filepath.Join(l.history.files.Root(), batch))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, log.Close()) }()
	plans, err := log.ExecutionPlans(ctx)
	if err != nil {
		return err
	}
	for _, plan := range plans {
		if !strings.HasPrefix(plan, "firemon-") {
			continue
		}
		records, err := log.Records(ctx, plan)
		if err != nil {
			return err
		}
		if err := l.checkCommandPlan(ctx, batch, plan, records); err != nil {
			return err
		}
	}
	return nil
}

// Legacy directory names include a hash suffix. Recover the actual plan ID
// from the record after deviceRecords has checked both path components.
func (l *attemptLog) checkJSONCommands(ctx context.Context, batch string) error {
	files, member := l.history.files, firemon.ManagementID(l.host)
	dir := path.Join(batch, "executions")
	plans, err := files.List(dir)
	if err != nil {
		return err
	}
	for _, name := range plans {
		if !strings.HasPrefix(name, "firemon-") {
			continue
		}
		records, err := deviceRecords(ctx, files, path.Join(dir, name), "", member, func(r apply.Record) apply.Identity { return r.Identity })
		if err != nil {
			return err
		}
		if len(records) > 0 {
			if err := l.checkCommandPlan(ctx, batch, records[0].Identity.PlanID, records); err != nil {
				return err
			}
		}
	}
	return nil
}

func (l *attemptLog) checkCommandPlan(ctx context.Context, batch, plan string, records []apply.Record) error {
	files, member := l.history.files, firemon.ManagementID(l.host)
	for _, rec := range records {
		if rec.Identity.PlanID != plan {
			return errors.New("filestore: mismatched command history")
		}
		if !rec.Sent() || firemon.ManagementID(rec.Identity.Device.Mgmt) != member {
			continue
		}
		// A different batch or a different invocation cannot prove that
		// these commands were only buffered or subsequently persisted.
		var r deploy.Receipt
		p := path.Join(batch, receiptPath(rec.Identity.PlanID, rec.Identity.Device.ID))
		if err := files.ReadJSON(ctx, p, 0, &r); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if !sameExecution(r.Record.Identity, rec.Identity) ||
			(!r.MayHaveWritten() && (r.Writes != deploy.Skipped || !reflect.DeepEqual(r.Record, rec))) ||
			(r.MayHaveWritten() && r.Origin == "" && !legacySettled(r)) {
			return unresolvedHistory(member, path.Join(batch, plan))
		}
	}
	return nil
}

func unresolvedHistory(member, key string) error {
	cause := fmt.Errorf("%w: reconcile pre-marker history for %s in %s", deploy.ErrUnconfirmedExecution, member, key)
	return failure.Wrap(failure.CodeUnconfirmed, "deploy", cause)
}

func legacySettled(r deploy.Receipt) bool {
	rec := r.Record
	return r.Settled && !r.ReportUnconfirmed && r.Persistence == deploy.Confirmed && r.Readback == deploy.Confirmed &&
		r.Writes == deploy.Confirmed && rec.Status == apply.StatusVerified && !rec.Unconfirmed && rec.Observed.Valid() &&
		rec.Pending == nil && rec.Acked > 0 && rec.Acked == len(rec.Commands)
}
