package filestore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"

	"github.com/gatework/netops/v2/apply"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/journal"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
)

// openExecutions opens the durable deployment history shared by invocations.
func openExecutions(root string) (*Executions, error) {
	s, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	j, err := journal.Open(s.Root(), nil)
	if err != nil {
		return nil, err
	}
	return &Executions{commands: j, executionHistory: &ReceiptHistory{files: s}}, nil
}

// Executions journals command progress and the outcomes of subsequent steps.
type Executions struct {
	*executionHistory
	commands  *journal.Journal
	selection Journals
}

type executionHistory = ReceiptHistory

// Close releases the SQLite command journal.
func (j *Executions) Close() error { return j.commands.Close() }

// Execution returns a command journal only for a bound writer.
func (j *Executions) Execution(planID, deviceID string) apply.Journal {
	if !j.selection.Writable() {
		return historicalCommands{}
	}
	return j.commands.Execution(planID, deviceID)
}

type historicalCommands struct{}

func (historicalCommands) Write(context.Context, apply.Record) error { return ErrHistoricalJournal }

// ReceiptHistory reads physical execution evidence without creating a journal.
type ReceiptHistory struct {
	files *store.Store

	history []string
}

// OpenReceiptHistory opens an existing private journal for offline verification.
func OpenReceiptHistory(root string) (*ReceiptHistory, error) {
	files, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	return &ReceiptHistory{files: files}, nil
}

func receiptPath(planID, deviceID string) string {
	return "receipts/" + store.Name(planID) + "/" + store.Name(deviceID) + ".json"
}

// Receipt resolves all physical write evidence in one lookup. A sent command
// journal without phase evidence is returned as an unresolved physical attempt.
func (j *ReceiptHistory) Receipt(ctx context.Context, id apply.Identity) (deploy.Receipt, bool, error) {
	r, found, err := j.localReceipt(ctx, id)
	if err != nil {
		return r, found, err
	}
	for _, root := range j.history {
		prior, err := OpenReceiptHistory(root)
		if err != nil {
			return r, found, err
		}
		other, exists, err := prior.localReceipt(ctx, id)
		if err != nil {
			return other, exists, err
		}
		if !exists || !other.MayHaveWritten() {
			continue
		}
		if found && r.MayHaveWritten() {
			return r, true, fmt.Errorf("%w: conflicting execution roots", deploy.ErrUnconfirmedExecution)
		}
		r, found = other, true
	}
	return r, found, nil
}

func (j *ReceiptHistory) localReceipt(ctx context.Context, id apply.Identity) (deploy.Receipt, bool, error) {
	r, found, err := j.physicalReceipt(ctx, id.PlanID, id.Device.ID)
	if err != nil {
		return r, found, err
	}
	if found && r.MayHaveWritten() {
		if r.Reconciliation != nil {
			// The physical receipt is immutable. Only a separate, verified
			// observation may release its write barrier.
			return r, true, deploy.ErrReviewMismatch
		}
		key, err := resolutionPath(r)
		if err != nil {
			return r, false, err
		}
		var v deploy.Reconciliation
		switch err := j.files.ReadJSON(ctx, key, 4096, &v); {
		case err == nil:
			if err := j.checkReconciliation(ctx, r, &v); err != nil {
				return r, true, errors.Join(deploy.ErrUnconfirmedExecution, err)
			}
			r.Reconciliation = &v
		case !errors.Is(err, store.ErrNotFound):
			return r, false, err
		}
		return r, true, nil
	}
	rec, sent, err := j.priorCommands(ctx, id)
	if err != nil || !sent {
		return r, found, err
	}
	r = deploy.Receipt{Record: rec, Previous: true, ReportUnconfirmed: true, Writes: deploy.Unconfirmed, Readback: deploy.Unconfirmed, Persistence: deploy.Unconfirmed, Snapshot: deploy.Skipped}
	if rec.Observed != "" {
		r.Readback = deploy.Confirmed
	}
	return r, true, deploy.ErrUnconfirmedExecution
}

// Reconcile attaches an independently journaled dry read to the exact previous receipt.
func (j *Executions) Reconcile(ctx context.Context, r deploy.Receipt, v deploy.Reconciliation) error {
	if err := j.checkReconciliation(ctx, r, &v); err != nil {
		return err
	}
	if err := j.confirmCheckpoint(ctx, r); err != nil {
		return err
	}
	key, err := resolutionPath(r)
	if err != nil {
		return err
	}
	v.Recovery = nil // Only the read-only invocation carries publication proof.
	_, err = j.files.WriteJSON(ctx, key, v)
	return err
}

// A reconciliation is only a pointer. Validate it on both publication and
// reuse against the attempt binding and the independent read-only journal.
func (j *ReceiptHistory) checkReconciliation(ctx context.Context, r deploy.Receipt, v *deploy.Reconciliation) (err error) {
	if v.Recovery != nil {
		return deploy.ErrReviewMismatch
	}
	check, err := j.Attempt(ctx, v.Attempt)
	if err != nil {
		return err
	}
	if r.Origin == "" || check.Operation != "verify" || check.Source != r.Origin || check.Previous ||
		check.Record.Observed != v.Observed || !sameExecution(check.Record.Identity, r.Record.Identity) {
		return deploy.ErrReviewMismatch
	}
	at, err := journal.OpenAttempt(ctx, j.files.Root(), v.Attempt)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, at.Close()) }()
	id := r.Record.Identity
	rec, err := at.Record(ctx, at.Plan, firemon.ManagementID(id.Device.Mgmt))
	if err != nil {
		return err
	}
	if !v.Observed.Valid() || rec.Observed != v.Observed || rec.Unconfirmed || rec.Mode != apply.ModeDryRun || rec.Sent() ||
		(rec.Status != apply.StatusDryRun && rec.Status != apply.StatusSatisfied) ||
		string(r.ReviewDigest) != at.Plan || !sameExecution(rec.Identity, id) {
		return deploy.ErrReviewMismatch
	}
	if check.Status == "complete" && check.Settled && !check.ReportUnconfirmed && check.Readback == deploy.Confirmed &&
		check.Persistence == deploy.Confirmed && check.ReviewDigest == r.ReviewDigest && check.Observation == "expected" {
		v.Recovery = &deploy.Recovery{WindowExpired: check.WindowExpired}
		if check.SnapshotName == r.SnapshotName && check.Environment == r.Environment && !check.ObservedAt.IsZero() &&
			!check.ObservedAt.Before(rec.Started) && !check.ObservedAt.After(rec.Finished) {
			v.Recovery.ObservedAt, v.Recovery.Snapshot = check.ObservedAt, check.Snapshot
			v.Recovery.Archive, v.Recovery.ObjectIndex = check.Archive, check.ObjectIndex
		}
	}
	return nil
}

// SaveReceipt atomically replaces the current receipt.
func (j *Executions) SaveReceipt(ctx context.Context, r deploy.Receipt) error {
	if !j.selection.Writable() {
		return ErrHistoricalJournal
	}
	return j.saveReceipt(ctx, r)
}

func (j *Executions) saveReceipt(ctx context.Context, r deploy.Receipt) error {
	id := r.Record.Identity
	_, err := j.files.WriteJSON(ctx, receiptPath(id.PlanID, id.Device.ID), r)
	return err
}

// A crash between the per-attempt checkpoint and the shared receipt may
// leave the latter one phase behind. Only the pending owner can repair that
// window, using its durable receipt and a read bound to that exact attempt.
func (j *Executions) confirmCheckpoint(ctx context.Context, r deploy.Receipt) error {
	id := r.Record.Identity
	current, found, err := j.physicalReceipt(ctx, id.PlanID, id.Device.ID)
	if err != nil {
		return err
	}
	if found && reflect.DeepEqual(current, r) {
		return nil
	}
	pending, err := j.Pending(ctx, id.Device.Mgmt)
	if err != nil {
		return err
	}
	if pending != r.Origin || found && (current.Origin != r.Origin || !sameExecution(current.Record.Identity, id) || current.ReviewDigest != r.ReviewDigest) {
		return deploy.ErrReviewMismatch
	}
	original, err := j.Attempt(ctx, pending)
	if err != nil {
		return err
	}
	if original.Operation != "apply" || original.Previous || !reflect.DeepEqual(original.Receipt, r) {
		return deploy.ErrReviewMismatch
	}
	return j.saveReceipt(ctx, r)
}

// Another attempt with the same wire commands has a distinct receipt and cannot
// inherit this reconciliation.
func resolutionPath(r deploy.Receipt) (string, error) {
	r.Previous, r.Reconciliation = false, nil
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("filestore: encode original deployment receipt: %w", err)
	}
	return "reconciliations/" + string(evidence.DigestOf(b)) + ".json", nil
}

func (j *ReceiptHistory) physicalReceipt(ctx context.Context, planID, deviceID string) (r deploy.Receipt, found bool, err error) {
	records, err := deviceRecords(ctx, j.files, path.Dir(receiptPath(planID, deviceID)), planID, deviceID,
		func(r deploy.Receipt) apply.Identity { return r.Record.Identity })
	if err != nil || len(records) == 0 {
		return r, false, err
	}
	r = records[0]
	var sent bool
	for _, prior := range records {
		if prior.MayHaveWritten() {
			if sent {
				return r, true, fmt.Errorf("%w: multiple receipts for one physical device and plan", deploy.ErrUnconfirmedExecution)
			}
			r, sent = prior, true
		}
	}
	return r, true, nil
}

// Earlier SDKs keyed files by inventory ID. Within this one execution,
// locate those aliases by their recorded physical address. The record must
// still belong to its plan directory and original inventory filename.
func deviceRecords[T any](ctx context.Context, files *store.Store, dir, planID, deviceID string, identity func(T) apply.Identity) ([]T, error) {
	names, err := files.List(dir)
	if err != nil {
		return nil, err
	}
	exact := store.Name(deviceID) + ".json"
	var matches []T
	for _, name := range names {
		if path.Ext(name) != ".json" {
			continue
		}
		var r T
		if err := files.ReadJSON(ctx, path.Join(dir, name), 0, &r); err != nil {
			return nil, err
		}
		id := identity(r)
		if name != exact && firemon.ManagementID(id.Device.Mgmt) != deviceID {
			continue
		}
		if (planID != "" && id.PlanID != planID) || path.Base(dir) != store.Name(id.PlanID) || name != store.Name(id.Device.ID)+".json" {
			return nil, fmt.Errorf("filestore: execution in %q disagrees with its identity", name)
		}
		matches = append(matches, r)
	}
	return matches, nil
}

// priorCommands finds a possibly sent command record without a deployment
// receipt. Older releases keyed their record by the first 16 hex digits of
// the wire digest. The full digest, baseline and physical device must agree.
func (j *ReceiptHistory) priorCommands(ctx context.Context, id apply.Identity) (apply.Record, bool, error) {
	if id.PlanID == "" || !id.PlanDigest.Valid() || !id.Baseline.Valid() {
		return apply.Record{}, false, errors.New("filestore: incomplete execution identity")
	}
	id.Device = id.Device.Normalize()
	if err := id.Device.Validate(); err != nil || id.Device.Platform == "" {
		return apply.Record{}, false, errors.New("filestore: incomplete execution target")
	}
	legacy := "firemon-" + string(id.PlanDigest)[:16]
	for _, key := range []string{id.PlanID, legacy} {
		if r, found, err := j.commandRecord(ctx, id, "", key); found || err != nil {
			return r, found, err
		}
	}
	// Previous CLI invocations each created a netops NewBatch directory.
	// Inspect the plan directory for this digest in each historical batch.
	batches, err := os.ReadDir(j.files.Root())
	if err != nil {
		return apply.Record{}, false, fmt.Errorf("filestore: list deployment batches: %w", err)
	}
	for _, b := range slices.Backward(batches) {
		if b.IsDir() && batchDirectory.MatchString(b.Name()) {
			if r, found, err := j.commandRecord(ctx, id, b.Name(), legacy); found || err != nil {
				return r, found, err
			}
		}
	}
	return apply.Record{}, false, nil
}

// NewBatch uses UTC+8 seconds with an optional two-digit collision suffix.
var batchDirectory = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}(_[0-9]{2})?$`)

// commandRecords checks both the previous JSON layout and the SQLite
// journal. A batch without a SQLite database can still contain a sent write.
func (j *ReceiptHistory) commandRecords(ctx context.Context, batch, key, deviceID string) (out []apply.Record, err error) {
	dir := path.Join(batch, "executions", store.Name(key))
	prior, err := deviceRecords(ctx, j.files, dir, key, deviceID, func(r apply.Record) apply.Identity { return r.Identity })
	if err != nil {
		return nil, err
	}
	log, err := journal.OpenExisting(ctx, filepath.Join(j.files.Root(), batch))
	if errors.Is(err, os.ErrNotExist) {
		return prior, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, log.Close()) }()
	records, err := log.Records(ctx, key)
	if err != nil {
		return nil, err
	}
	return append(prior, records...), nil
}

func (j *ReceiptHistory) commandRecord(ctx context.Context, id apply.Identity, batch, key string) (apply.Record, bool, error) {
	records, err := j.commandRecords(ctx, batch, key, id.Device.ID)
	if err != nil {
		return apply.Record{}, false, err
	}
	for _, r := range records {
		old := r.Identity
		if old.Device.ID != id.Device.ID && firemon.ManagementID(old.Device.Mgmt) != id.Device.ID {
			continue
		}
		device := old.Device.Normalize()
		if old.PlanID != key || device.Mgmt != id.Device.Mgmt || device.Platform != id.Device.Platform || !old.PlanDigest.Valid() || !old.Baseline.Valid() {
			return apply.Record{}, false, fmt.Errorf("filestore: cannot establish the identity of execution %q", key)
		}
		if old.PlanDigest != id.PlanDigest || old.Baseline != id.Baseline {
			if key != id.PlanID {
				continue // the short key did not distinguish this different execution
			}
			return apply.Record{}, false, fmt.Errorf("filestore: execution %q disagrees with its baseline or script", key)
		}
		if !r.Sent() {
			continue
		}
		if batch == "" && key == id.PlanID {
			local, err := j.onlyBuffered(ctx, r)
			if err != nil {
				return apply.Record{}, false, err
			}
			if local {
				continue
			}
		}
		return r, true, nil
	}
	return apply.Record{}, false, nil
}

// A candidate's journal can acknowledge locally buffered commands. Only the
// phase receipt for the exact same record can rule out a physical write.
func (j *ReceiptHistory) onlyBuffered(ctx context.Context, rec apply.Record) (bool, error) {
	var r deploy.Receipt
	err := j.files.ReadJSON(ctx, receiptPath(rec.Identity.PlanID, rec.Identity.Device.ID), 0, &r)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return r.Writes == deploy.Skipped && !r.MayHaveWritten() && reflect.DeepEqual(r.Record, rec), nil
}
