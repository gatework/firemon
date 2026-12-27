package workflow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/gatework/netops/v2/store"

	"github.com/gatework/firemon/adapter/filestore"
	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// CheckCloudHistory rejects a mutable cache view while an older write on
// the same provider account is unresolved. Fixed snapshots remain readable.
func CheckCloudHistory(ctx context.Context, journals filestore.Journals, target v.Target) error {
	return checkCloudRoots(ctx, journals.History(), target, "")
}

func checkCloudRoots(ctx context.Context, roots []string, target v.Target, digest string) error {
	for _, root := range roots {
		files, err := store.OpenExisting(root)
		if err != nil {
			return err
		}
		pending, err := readCloudPending(ctx, files, cloudPendingPath(target.AccountID))
		if err != nil {
			return err
		}
		if pending != "" {
			return fmt.Errorf("cloud change: resolve pending approval %s in journal %s before writing", pending, root)
		}
		if digest != "" {
			names, err := files.List("cloud/plans/" + digest)
			if err != nil {
				return err
			}
			if len(names) > 0 {
				return fmt.Errorf("cloud change: conflicting approval %s in journal %s", digest, root)
			}
		}
	}
	return nil
}

func lockCloudJournals(ctx context.Context, journals filestore.Journals, files *store.Store, p CloudOrder) (io.Closer, error) {
	active := files
	historical := journals.Root() != journals.Active()
	if historical {
		var err error
		active, err = store.OpenExisting(journals.Active())
		if err != nil {
			return nil, err
		}
	}
	t := p.Baseline.Target
	lock, err := active.Lock(ctx, cloudPendingPath(t.AccountID), 30*time.Second)
	if err != nil {
		return nil, err
	}
	if historical {
		// Only the active root accepts new writes. Invalidate its cache before
		// reconciliation can release a marker in a different directory.
		err = checkCloudRoots(ctx, []string{journals.Active()}, t, p.Digest)
		if err == nil {
			_, err = active.WriteJSON(ctx, cloudBookRevision(t.AccountID), cloudRevision{Approval: p.Digest, ObservedAt: time.Now().UTC()})
		}
	} else {
		err = checkCloudRoots(ctx, journals.History(), t, p.Digest)
	}
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	return lock, nil
}
