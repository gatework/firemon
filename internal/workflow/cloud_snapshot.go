package workflow

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"

	v "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// CloudSnapshotRef identifies a fixed API observation and its semantic state.
// Repeated observations of the same policy can have different hit counts.
type CloudSnapshotRef struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	ObservedAt  time.Time `json:"observed_at"`
	Unverified  bool      `json:"unverified,omitempty"`
	FixedOnly   bool      `json:"fixed_only,omitempty"`
	Revision    string    `json:"revision,omitempty"`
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
	if err != nil {
		return nil, err
	}
	for i, ref := range refs {
		if !evidence.Digest(ref.ID).Valid() || !evidence.Digest(ref.Fingerprint).Valid() || ref.ObservedAt.IsZero() ||
			(i > 0 && ref.ObservedAt.After(refs[i-1].ObservedAt)) {
			return nil, errors.New("cloud snapshot: invalid observation index")
		}
	}
	return refs, nil
}

// StoreCloudSnapshot imports a complete observation under the account lock.
func StoreCloudSnapshot(ctx context.Context, root string, s v.Snapshot) (string, error) {
	_, path, err := publishCloudSnapshot(ctx, root, s.Target, func(context.Context, v.Target) (v.Snapshot, error) {
		return s, nil
	})
	return path, err
}

// CollectCloudSnapshot serializes the entire live read and publication with
// changes to this account, including updates to shared address books.
func CollectCloudSnapshot(ctx context.Context, root string, t v.Target, collect func(context.Context, v.Target) (v.Snapshot, error)) (v.Snapshot, error) {
	s, _, err := publishCloudSnapshot(ctx, root, t, func(ctx context.Context, t v.Target) (v.Snapshot, error) {
		return collectLiveCloud(ctx, t, collect)
	})
	return s, err
}

// collectLiveCloud bounds a provider observation to the current read. The
// policy fingerprint intentionally excludes observation times and counters.
func collectLiveCloud(ctx context.Context, t v.Target, collect func(context.Context, v.Target) (v.Snapshot, error)) (v.Snapshot, error) {
	if collect == nil {
		return v.Snapshot{}, errors.New("cloud snapshot: missing collector")
	}
	if err := ctx.Err(); err != nil {
		return v.Snapshot{}, err
	}
	start := time.Now().UTC()
	s, err := collect(ctx, t)
	switch {
	case err != nil:
		return v.Snapshot{}, err
	case ctx.Err() != nil:
		return v.Snapshot{}, ctx.Err()
	case s.Target != t:
		return v.Snapshot{}, errors.New("cloud snapshot: collected target mismatch")
	case !s.Complete:
		return v.Snapshot{}, errors.New("cloud snapshot: incomplete observation")
	case s.ObservedAt.Before(start) || s.ObservedAt.After(time.Now().UTC()):
		return v.Snapshot{}, errors.New("cloud snapshot: observation outside collection interval")
	}
	return s, nil
}

func publishCloudSnapshot(ctx context.Context, root string, t v.Target, collect func(context.Context, v.Target) (v.Snapshot, error)) (s v.Snapshot, path string, err error) {
	if err := t.Validate(); err != nil {
		return s, "", err
	}
	files, err := store.Open(root)
	if err != nil {
		return s, "", err
	}
	marker := cloudPendingPath(t.AccountID)
	lock, err := files.Lock(ctx, marker, 30*time.Second)
	if err != nil {
		return s, "", err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err := checkCloudAccount(ctx, files, t); err != nil {
		return s, "", err
	}
	s, err = collect(ctx, t)
	if err != nil {
		return v.Snapshot{}, "", err
	}
	path, err = storeCloudSnapshot(ctx, files, s, false)
	if err != nil {
		return v.Snapshot{}, "", err
	}
	return s, path, nil
}

// The caller holds the account lock. Store immutable evidence first, then
// publish the index atomically in observation order, independent of arrival.
func storeCloudSnapshot(ctx context.Context, files *store.Store, s v.Snapshot, unverified bool) (string, error) {
	ref, err := snapshotRef(s)
	if err != nil {
		return "", err
	}
	revision, since, err := currentCloudRevision(ctx, files, s.Target)
	if err != nil {
		return "", err
	}
	// Never promote a clock-skewed import later just because time passed.
	ref.FixedOnly = ref.ObservedAt.After(time.Now().UTC())
	ref.Revision, ref.Unverified = revision, unverified || ref.ObservedAt.Before(since)
	key := cloudSnapshotKey(s.Target)
	refs, err := readCloudRefs(ctx, files, key)
	if err != nil {
		return "", err
	}
	path := key + "/" + ref.ID + ".json"
	for i, prev := range refs {
		if prev.ID == ref.ID {
			if _, err := LoadFixedCloudSnapshot(ctx, files.Root(), s.Target, ref.ID); err != nil {
				return "", err
			}
			if prev.Fingerprint != ref.Fingerprint || !prev.ObservedAt.Equal(ref.ObservedAt) {
				return "", errors.New("cloud snapshot: observation index mismatch")
			}
			// Reimporting the same observation cannot turn it into new proof.
			if !prev.Unverified && unverified {
				refs[i].Unverified = true
				if _, err := files.WriteJSON(ctx, key+"/index.json", refs); err != nil {
					return "", err
				}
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
	first, err := latestCloudRef(ctx, files, t)
	if err != nil {
		return v.Snapshot{}, err
	}
	return loadCurrentCloudSnapshot(ctx, files, t, first)
}

func checkCloudAccount(ctx context.Context, files *store.Store, t v.Target) error {
	pending, err := readCloudPending(ctx, files, cloudPendingPath(t.AccountID))
	if err != nil {
		return err
	}
	if pending != "" {
		return fmt.Errorf("cloud snapshot: verify pending approval %s or select a fixed historical snapshot", pending)
	}
	return nil
}

func latestCloudRef(ctx context.Context, files *store.Store, t v.Target) (CloudSnapshotRef, error) {
	if err := t.Validate(); err != nil {
		return CloudSnapshotRef{}, err
	}
	if err := checkCloudAccount(ctx, files, t); err != nil {
		return CloudSnapshotRef{}, err
	}
	refs, err := readCloudRefs(ctx, files, cloudSnapshotKey(t))
	if err != nil {
		return CloudSnapshotRef{}, err
	}
	if len(refs) == 0 {
		return CloudSnapshotRef{}, fmt.Errorf("%w: no observation for cloud target %s", store.ErrNotFound, t.ID)
	}
	revision, since, err := currentCloudRevision(ctx, files, t)
	if err != nil {
		return CloudSnapshotRef{}, err
	}
	// Evidence imported before a write can have a clock ahead of ours.
	// Never let it shadow a fresh observation under the new revision.
	now := time.Now().UTC()
	i := slices.IndexFunc(refs, func(r CloudSnapshotRef) bool {
		return !r.FixedOnly && r.Revision == revision && !r.ObservedAt.Before(since) && !r.ObservedAt.After(now)
	})
	if i < 0 {
		return CloudSnapshotRef{}, errors.New("cloud snapshot: no current observation for this time and revision; refresh or select a fixed observation")
	}
	first := refs[i]
	for _, r := range refs[i:] {
		if !first.ObservedAt.Equal(r.ObservedAt) {
			break
		}
		if r.FixedOnly || r.Revision != revision {
			continue
		}
		if r.Unverified {
			return CloudSnapshotRef{}, errors.New("cloud snapshot: latest observation requires reconciliation")
		}
		if first.Fingerprint != r.Fingerprint {
			return CloudSnapshotRef{}, errors.New("cloud snapshot: observations at the same time disagree; select a fixed observation")
		}
	}
	return first, nil
}

func loadCurrentCloudSnapshot(ctx context.Context, files *store.Store, t v.Target, first CloudSnapshotRef) (v.Snapshot, error) {
	s, err := LoadFixedCloudSnapshot(ctx, files.Root(), t, first.ID)
	if err != nil {
		return v.Snapshot{}, err
	}
	fp, err := s.Fingerprint()
	if err != nil || !s.ObservedAt.Equal(first.ObservedAt) || fp != first.Fingerprint {
		return v.Snapshot{}, errors.New("cloud snapshot: observation index mismatch")
	}
	// Offline reads must not create a lock file. Check both the account and
	// the selected ID again: a complete change can occur between marker reads.
	current, err := latestCloudRef(ctx, files, t)
	if err != nil {
		return v.Snapshot{}, err
	}
	if current.ID != first.ID || current.Fingerprint != fp || !current.ObservedAt.Equal(s.ObservedAt) {
		return v.Snapshot{}, errors.New("cloud snapshot: latest observation changed during read")
	}
	return s, nil
}
