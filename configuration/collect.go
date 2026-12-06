package configuration

import (
	"context"
	"errors"
	"os"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
)

// Reader is implemented by the NetOps configuration source. The caller owns
// the connection and its credentials; the archive receives observations only.
type Reader interface {
	Read(ctx context.Context, target device.Device, mode cache.Mode) (archive.Observation, error)
}

// CollectionRequest defines physical targets and the maximum concurrent reads.
// With BackupRoot, the standard NetOps backup is also retained in a dated
// directory. Without it, only the immutable set is retained.
type CollectionRequest struct {
	Scope      Scope
	Parallel   int
	BackupRoot string
}

// Collect requests fresh running configurations and publishes one fixed set.
// An unavailable device remains on the roster. Cancellation stops publication.
func Collect(ctx context.Context, a Archive, req CollectionRequest, reader Reader) (*SnapshotSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := a.check(); err != nil {
		return nil, err
	}
	if reader == nil || len(req.Scope.Targets) == 0 {
		return nil, errors.New("configuration: collection requires a reader and explicit targets")
	}
	scope, err := req.Scope.normalized()
	if err != nil {
		return nil, err
	}
	root := req.BackupRoot
	if root == "" {
		root, err = os.MkdirTemp("", "firemon-collect-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(root)
	}
	st, err := store.NewBatch(root, a.now())
	if err != nil {
		return nil, err
	}
	devices := make([]device.Device, len(scope.Targets))
	for i, t := range scope.Targets {
		devices[i] = t.Device
	}
	if err := backup.Begin(ctx, st, devices); err != nil {
		return nil, err
	}
	rep, err := batch.Run(ctx, devices, batch.Options[backup.FileReceipt]{Workers: req.Parallel, Task: func(ctx context.Context, d device.Device) (backup.FileReceipt, error) {
		obs, err := reader.Read(ctx, d, cache.ModeLive)
		if err != nil {
			return backup.FileReceipt{}, err
		}
		if !fresh(obs, d) {
			return backup.FileReceipt{}, failure.New(failure.CodeUnconfirmed, "configuration collection did not return a fresh observation for the requested member")
		}
		return backup.Save(ctx, st, d, []byte(obs.Text), obs.RecordedAt, cache.SourceCollected)
	}})
	if err != nil {
		return nil, err
	}
	rows := make([]backup.FileReceipt, 0, len(rep.Results))
	for _, r := range rep.Results {
		row := r.Value
		if r.State != batch.StateSucceeded {
			row = backup.FileReceipt{Selection: backup.Target(r.Device), Status: string(r.State), Code: string(failure.Primary(r.Err))}
		}
		rows = append(rows, row)
	}
	if err := backup.Finish(ctx, st, rows); err != nil {
		return nil, err
	}
	return a.SealCollection(ctx, ImportRequest{Directory: st.Root(), Scope: req.Scope})
}

func fresh(obs archive.Observation, d device.Device) bool {
	if obs.Cached || obs.Text == "" || obs.Receipt == nil || obs.Receipt.Source != cache.SourceCollected || obs.RecordedAt.IsZero() || obs.RefreshError != nil {
		return false
	}
	if obs.Digest != "" && obs.Digest != evidence.DigestString(obs.Text) {
		return false
	}
	identity := obs.Receipt.Device
	return identity.Mgmt.Unmap() == d.Mgmt.Unmap() && identity.ID == d.ID && identity.Platform == d.Platform &&
		(identity.Labels["view"] == "" || identity.Labels["view"] == d.Labels["view"])
}

// SealCollection publishes a completed NetOps collection with its original
// observation times. Imported files without collection receipts use Import.
func (a Archive) SealCollection(ctx context.Context, req ImportRequest) (*SnapshotSet, error) {
	return a.importDirectory(ctx, req, "collect")
}
