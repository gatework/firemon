package filestore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/journal"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
)

// OpenExecutions opens the durable deployment history shared by invocations.
func OpenExecutions(root string) (*Executions, error) {
	s, err := store.Open(root)
	if err != nil {
		return nil, err
	}
	j, err := journal.Open(s.Root(), nil)
	if err != nil {
		return nil, err
	}
	return &Executions{Journal: j, files: s}, nil
}

// Executions journals command progress and the outcomes of subsequent steps.
type Executions struct {
	*journal.Journal
	files *store.Store
}

func receiptPath(planID, deviceID string) string {
	return "receipts/" + store.Name(planID) + "/" + store.Name(deviceID) + ".json"
}

// Receipt returns the last durable receipt of this plan on this physical device.
func (j *Executions) Receipt(ctx context.Context, planID, deviceID string) (r deploy.Receipt, found bool, err error) {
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
		if id.PlanID != planID || name != store.Name(id.Device.ID)+".json" {
			return nil, fmt.Errorf("filestore: execution in %q disagrees with its identity", name)
		}
		matches = append(matches, r)
	}
	return matches, nil
}

// LegacyExecution finds a possibly sent command record without a deployment
// receipt. Older releases keyed their record by the first 16 hex digits of
// the wire digest. The full digest, baseline and physical device must agree.
func (j *Executions) LegacyExecution(ctx context.Context, id apply.Identity) (apply.Record, bool, error) {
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

// SaveReceipt atomically replaces the current receipt.
func (j *Executions) SaveReceipt(ctx context.Context, r deploy.Receipt) error {
	id := r.Record.Identity
	_, err := j.files.WriteJSON(ctx, receiptPath(id.PlanID, id.Device.ID), r)
	return err
}

// NewBatch uses UTC+8 seconds with an optional two-digit collision suffix.
var batchDirectory = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}(_[0-9]{2})?$`)

func (j *Executions) commandRecord(ctx context.Context, id apply.Identity, batch, key string) (apply.Record, bool, error) {
	dir := path.Join(batch, "executions", store.Name(key))
	records, err := deviceRecords(ctx, j.files, dir, key, id.Device.ID, func(r apply.Record) apply.Identity { return r.Identity })
	if err != nil {
		return apply.Record{}, false, err
	}
	for _, r := range records {
		old := r.Identity
		device := old.Device.Normalize()
		if device.Mgmt != id.Device.Mgmt || device.Platform != id.Device.Platform || !old.PlanDigest.Valid() || !old.Baseline.Valid() {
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
func (j *Executions) onlyBuffered(ctx context.Context, rec apply.Record) (bool, error) {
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
