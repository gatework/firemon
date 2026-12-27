package workflow

import (
	"context"
	"errors"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
)

// A missing reverse pointer cannot make a rolled-back approval look live.
// Keep a second index outside the plan directory, written before dispatch.
func rollbackIndex(original string) string { return "cloud/rollbacks/" + original + ".json" }

func recordRollbackLink(ctx context.Context, files *store.Store, p CloudOrder) error {
	if p.Original == "" {
		_, err := files.WriteJSON(ctx, rollbackIndex(p.Digest), "")
		return err
	}
	if _, err := files.WriteJSON(ctx, reversePath(p.Original), p.Digest); err != nil {
		return err
	}
	_, err := files.WriteJSON(ctx, rollbackIndex(p.Original), p.Digest)
	return err
}

func linkedCloudRollback(ctx context.Context, files *store.Store, digest string) (CloudResult, error) {
	var reverse, index string
	if err := files.ReadJSON(ctx, reversePath(digest), 4096, &reverse); err != nil && !errors.Is(err, store.ErrNotFound) {
		return CloudResult{}, err
	}
	err := files.ReadJSON(ctx, rollbackIndex(digest), 4096, &index)
	if errors.Is(err, store.ErrNotFound) {
		err = checkLegacyRollbacks(ctx, files, digest, reverse)
	} else if err == nil && index != reverse {
		// A crash can separate the two index writes, but no operation
		// is sent until both writes are durable.
		err = checkRollbackDispatch(ctx, files, digest, index, reverse)
	}
	if err != nil || reverse == "" {
		return CloudResult{}, err
	}
	undo, err := readCloudOrder(ctx, files.Root(), reverse)
	if err != nil || undo.Original != digest {
		return CloudResult{}, errors.Join(errors.New("cloud receipt: rollback binding mismatch"), err)
	}
	return readCloudResult(ctx, files, undo, "rollback")
}

// Receipts written before the index existed must still account for all
// dispatched reversals, including one with a lost reverse pointer.
func checkLegacyRollbacks(ctx context.Context, files *store.Store, digest, reverse string) error {
	plans, err := files.List("cloud/plans")
	if err != nil {
		return err
	}
	for _, id := range plans {
		if !evidence.Digest(id).Valid() || id == digest || id == reverse {
			continue
		}
		var rec CloudResult
		if err := files.ReadJSON(ctx, cloudResultPath(id), cloudFileLimit, &rec); errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return err
		}
		if rec.Action != "rollback" || len(rec.Steps) == 0 {
			continue
		}
		p, err := readCloudOrder(ctx, files.Root(), id)
		if err != nil {
			return err
		}
		if p.Original == digest {
			return errors.New("cloud receipt: missing or conflicting rollback link")
		}
	}
	return nil
}

func checkRollbackDispatch(ctx context.Context, files *store.Store, digest string, ids ...string) error {
	for _, id := range ids {
		if id == "" {
			continue
		}
		undo, err := readCloudOrder(ctx, files.Root(), id)
		if err != nil || undo.Original != digest {
			return errors.Join(errors.New("cloud receipt: rollback index mismatch"), err)
		}
		rec, err := readCloudResult(ctx, files, undo, "rollback")
		if err != nil || len(rec.Steps) > 0 {
			return errors.Join(errors.New("cloud receipt: conflicting rollback history"), err)
		}
	}
	return nil
}
