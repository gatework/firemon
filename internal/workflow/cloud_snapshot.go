package workflow

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store"

	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// CloudSnapshotRef identifies a fixed API observation and its semantic state.
// Repeated observations of the same policy can have different hit counts.
type CloudSnapshotRef struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	ObservedAt  time.Time `json:"observed_at"`
}

func cloudSnapshotKey(t v.Target) string {
	b, _ := json.Marshal(t)
	return "cloud/snapshots/" + string(evidence.DigestOf(b))
}

func snapshotRef(s v.Snapshot) (CloudSnapshotRef, error) {
	if err := s.Target.Validate(); err != nil {
		return CloudSnapshotRef{}, err
	}
	if !s.Complete || s.ObservedAt.IsZero() {
		return CloudSnapshotRef{}, errors.New("cloud snapshot: incomplete or undated observation")
	}
	fingerprint, err := s.Fingerprint()
	if err != nil {
		return CloudSnapshotRef{}, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return CloudSnapshotRef{}, fmt.Errorf("cloud snapshot: %w", err)
	}
	return CloudSnapshotRef{ID: string(evidence.DigestOf(b)), Fingerprint: fingerprint, ObservedAt: s.ObservedAt}, nil
}

func readCloudRefs(ctx context.Context, files *store.Store, key string) ([]CloudSnapshotRef, error) {
	var refs []CloudSnapshotRef
	err := files.ReadJSON(ctx, key+"/index.json", cloudFileLimit, &refs)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return refs, err
}

// StoreCloudSnapshot publishes an immutable observation followed by an atomic
// index update. The scope lease serializes concurrent collectors and writers.
// Latest is always chosen by observation time, independent of arrival order.
func StoreCloudSnapshot(ctx context.Context, root string, s v.Snapshot) (string, error) {
	ref, err := snapshotRef(s)
	if err != nil {
		return "", err
	}
	files, err := store.Open(root)
	if err != nil {
		return "", err
	}
	key := cloudSnapshotKey(s.Target)
	lock, err := files.Lock(ctx, key, 30*time.Second)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	refs, err := readCloudRefs(ctx, files, key)
	if err != nil {
		return "", err
	}
	path := key + "/" + ref.ID + ".json"
	for _, prev := range refs {
		if prev.ID == ref.ID {
			if _, err := LoadFixedCloudSnapshot(ctx, root, s.Target, ref.ID); err != nil {
				return "", err
			}
			return files.Path(path)
		}
	}
	if _, err := files.WriteJSON(ctx, path, s); err != nil {
		return "", err
	}
	refs = append(refs, ref)
	slices.SortFunc(refs, func(a, b CloudSnapshotRef) int {
		return cmp.Or(b.ObservedAt.Compare(a.ObservedAt), cmp.Compare(a.ID, b.ID))
	})
	if _, err := files.WriteJSON(ctx, key+"/index.json", refs); err != nil {
		return "", err
	}
	return files.Path(path)
}

// CloudSnapshots lists observed versions of exactly one cloud target, newest first.
func CloudSnapshots(ctx context.Context, root string, t v.Target) ([]CloudSnapshotRef, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	files, err := store.OpenExisting(root)
	if err != nil {
		return nil, err
	}
	return readCloudRefs(ctx, files, cloudSnapshotKey(t))
}

// LoadFixedCloudSnapshot checks the content digest and identity of a specific
// observation. This remains available while a newer cloud write awaits verification.
func LoadFixedCloudSnapshot(ctx context.Context, root string, t v.Target, id string) (v.Snapshot, error) {
	files, err := store.OpenExisting(root)
	if err != nil {
		return v.Snapshot{}, err
	}
	if !evidence.Digest(id).Valid() {
		return v.Snapshot{}, errors.New("cloud snapshot: invalid observation ID")
	}
	var s v.Snapshot
	if err := files.ReadJSON(ctx, cloudSnapshotKey(t)+"/"+id+".json", cloudFileLimit, &s); err != nil {
		return s, err
	}
	ref, err := snapshotRef(s)
	if err != nil {
		return v.Snapshot{}, err
	}
	if s.Target != t || ref.ID != id {
		return v.Snapshot{}, errors.New("cloud snapshot: target or observation digest mismatch")
	}
	return s, nil
}

// LoadCloudSnapshot reads the latest observation. A write with uncertain scope
// blocks cached verdicts until reconciled; historical snapshots stay addressable.
func LoadCloudSnapshot(ctx context.Context, root string, t v.Target) (v.Snapshot, error) {
	files, err := store.OpenExisting(root)
	if err != nil {
		return v.Snapshot{}, err
	}
	var pending string
	err = files.ReadJSON(ctx, cloudPendingPath(t.AccountID), 4096, &pending)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return v.Snapshot{}, err
	}
	if pending != "" {
		return v.Snapshot{}, fmt.Errorf("cloud snapshot: verify pending approval %s or select a fixed historical snapshot", pending)
	}
	refs, err := CloudSnapshots(ctx, root, t)
	if err != nil {
		return v.Snapshot{}, err
	}
	if len(refs) == 0 {
		return v.Snapshot{}, fmt.Errorf("%w: no observation for cloud target %s", store.ErrNotFound, t.ID)
	}
	first := refs[0]
	for _, r := range refs[1:] {
		if !first.ObservedAt.Equal(r.ObservedAt) {
			break
		}
		if first.Fingerprint != r.Fingerprint {
			return v.Snapshot{}, errors.New("cloud snapshot: observations at the same time disagree; select a fixed observation")
		}
	}
	s, err := LoadFixedCloudSnapshot(ctx, root, t, first.ID)
	if err != nil {
		return v.Snapshot{}, err
	}
	fp, err := s.Fingerprint()
	if err != nil || !s.ObservedAt.Equal(first.ObservedAt) || fp != first.Fingerprint {
		return v.Snapshot{}, errors.New("cloud snapshot: observation index mismatch")
	}
	return s, nil
}
