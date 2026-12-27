package filestore

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/disk"
)

const (
	hitsDir   = "hits"
	hitSecond = "20060102T150405Z"
)

// ReadLatestHits reads an existing counter archive without creating a store.
// A missing root has the same meaning as a missing member within it.
func ReadLatestHits(ctx context.Context, root, member string, files Files) (hits.Snapshot, error) {
	return (CounterArchive{Root: root, Files: files}).ReadLatest(ctx, member)
}

// CounterArchive can dedicate its whole root to counters. SDK stores also
// contain configuration snapshots and keep counters in a member subdirectory.
type CounterArchive struct {
	Root     string
	Files    Files
	ByMember bool
}

// Open creates the archive for an explicit import or collection.
func (a CounterArchive) Open() (*Store, error) {
	s, err := New(a.Root, a.Files)
	if err != nil {
		return nil, err
	}
	s.memberCounters = a.ByMember
	return s, nil
}

func (s *Store) counterDir(device string) (string, error) {
	if err := ValidateName(device); err != nil {
		return "", err
	}
	if !s.memberCounters {
		return filepath.Join(s.root, device, hitsDir), nil
	}
	dir := filepath.Join(s.root, device)
	if err := bootstrap.CheckManagedPath(s.root, filepath.Join(dir, ".write.lock")); err != nil {
		return "", err
	}
	return dir, nil
}

// ReadLatest never creates an empty counter archive.
func (a CounterArchive) ReadLatest(ctx context.Context, member string) (hits.Snapshot, error) {
	root, files := a.Root, a.Files
	if files == nil {
		return hits.Snapshot{}, errors.New("filestore: file operations required")
	}
	if err := disk.CheckPrivate(root); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return hits.Snapshot{}, fmt.Errorf("%w: hits of %s", ErrNotFound, member)
		}
		return hits.Snapshot{}, err
	}
	s := Store{root: root, files: files, memberCounters: a.ByMember}
	return s.LatestHits(ctx, member)
}

// BindHits attributes an observation to this named snapshot. A declared
// historical fingerprint or a verified live fingerprint always takes precedence.
func (s Snapshot) BindHits(observation hits.Snapshot) (hits.Snapshot, error) {
	if observation.Fingerprint == "" || observation.Fingerprint == s.Fingerprint {
		scope := s.VirtualSystem
		if s.Config != nil {
			scope = s.Config.VirtualSystem
		}
		if (s.Config != nil || s.Model == firemon.ModelVersion) && !observation.MatchesVirtualSystem(scope) {
			return hits.Snapshot{}, fmt.Errorf("%w: hit counters belong to a different virtual system", ErrChanged)
		}
	}
	bound, ok := observation.Bind(s.Device, s.Vendor, s.Fingerprint)
	if !ok {
		return hits.Snapshot{}, fmt.Errorf("%w: hit counters belong to a different member or vendor", ErrChanged)
	}
	host, err := BindHost(s.Host, observation.Host)
	if err != nil {
		return hits.Snapshot{}, fmt.Errorf("%w: hit counters belong to a different management address", err)
	}
	bound.Host = host
	return bound, nil
}

// SaveHits stores one collection of a device's rule hit counters. An
// identical retry preserves the original receipt. Conflicting evidence
// for the same instant returns ErrChanged.
func (s *Store) SaveHits(ctx context.Context, device string, snap hits.Snapshot) (err error) {
	dir, err := s.counterDir(device)
	if err != nil {
		return err
	}
	if err := s.files.PrepareDirectory(dir); err != nil {
		return fmt.Errorf("filestore: %w", err)
	}
	at := cmp.Or(snap.Taken, snap.ImportedAt)
	if at.IsZero() {
		snap.ImportedAt = time.Now().UTC()
		at = snap.ImportedAt
	}
	second := at.UTC().Format(hitSecond)
	suffix := fmt.Sprintf("%09d.json", at.Nanosecond())
	file := filepath.Join(dir, second+"-"+suffix)
	lock, err := s.files.Lock(ctx, filepath.Join(dir, ".write.lock"))
	if err != nil {
		return fmt.Errorf("filestore: lock hit counters: %w", err)
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	member, err := s.meta(ctx, device)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if snap.VirtualSystem != nil && member.Fingerprint != "" && member.Model != firemon.ModelVersion && (snap.Fingerprint == "" || snap.Fingerprint == member.Fingerprint) {
		member.Snapshot, err = s.Load(ctx, device)
		if err != nil {
			return err
		}
	}
	member.Device = device
	snap, err = member.BindHits(snap)
	if err != nil {
		return err
	}
	exists, err := s.hitObservationExists(ctx, snap, filepath.Join(dir, second+".json"), file, filepath.Join(dir, second+"_"+suffix))
	if err != nil || exists {
		return err
	}
	body, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("filestore: encode hits: %w", err)
	}
	// The published writer uses this same name without taking our lock.
	// Link publishes only if the observation has not already been written.
	tmp, err := os.CreateTemp(dir, ".hits-*")
	if err != nil {
		return fmt.Errorf("filestore: create hit snapshot: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("filestore: close temporary hit snapshot: %w", err)
	}
	if err := s.files.Write(ctx, tmp.Name(), body); err != nil {
		return fmt.Errorf("filestore: write hits: %w", err)
	}
	if err := os.Link(tmp.Name(), file); errors.Is(err, os.ErrExist) {
		old, err := s.readHits(ctx, file)
		if err != nil {
			return err
		}
		if !sameHitObservation(old, snap) {
			return fmt.Errorf("%w: different hit counters or provenance at this collection time", ErrChanged)
		}
	} else if err != nil {
		return fmt.Errorf("filestore: publish hits: %w", err)
	}
	return nil
}

// hitObservationExists compares published and historical layouts under the writer lock.
// A second-precision filename may hold a different fractional instant.
func (s *Store) hitObservationExists(ctx context.Context, snap hits.Snapshot, legacy string, paths ...string) (bool, error) {
	exists := false
	for _, path := range append(paths, legacy) {
		old, err := s.readHits(ctx, path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		if path == legacy && !cmp.Or(old.Taken, old.ImportedAt).Equal(cmp.Or(snap.Taken, snap.ImportedAt)) {
			continue
		}
		if !sameHitObservation(old, snap) {
			return false, fmt.Errorf("%w: different hit counters or provenance at this collection time", ErrChanged)
		}
		exists = true
	}
	return exists, nil
}

func sameHitObservation(a, b hits.Snapshot) bool {
	_, hostErr := BindHost(a.Host, b.Host)
	return hostErr == nil && (a.Firewall == "" || a.Firewall == b.Firewall) &&
		a.Fingerprint == b.Fingerprint && a.CompatiblePolicy(b) && a.SameCounters(b)
}

// LatestHits returns the most recent hit counters of a device.
func (s *Store) LatestHits(ctx context.Context, device string) (hits.Snapshot, error) {
	dir, err := s.counterDir(device)
	if err != nil {
		return hits.Snapshot{}, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return hits.Snapshot{}, fmt.Errorf("%w: hits of %s", ErrNotFound, device)
	}
	if err != nil {
		return hits.Snapshot{}, fmt.Errorf("filestore: %w", err)
	}
	// ReadDir sorts names. Within the latest UTC second, the legacy name
	// and both fractional spellings sort separately. The newest file of
	// each spelling is sufficient; the stored observation time decides.
	var latest hits.Snapshot
	var second string
	var conflicting bool
	seen := map[byte]bool{}
	for _, entry := range slices.Backward(entries) {
		name := entry.Name()
		if entry.IsDir() || len(name) < len(hitSecond)+len(".json") || !strings.HasSuffix(name, ".json") {
			continue
		}
		prefix, separator := name[:len(hitSecond)], name[len(hitSecond)]
		if separator != '.' && separator != '-' && separator != '_' {
			continue
		}
		if second != "" && prefix != second {
			break
		}
		second = prefix
		if seen[separator] {
			continue
		}
		seen[separator] = true
		snap, err := s.readHits(ctx, filepath.Join(dir, name))
		if err != nil {
			return hits.Snapshot{}, err
		}
		if snap.Firewall != "" && snap.Firewall != device {
			return hits.Snapshot{}, fmt.Errorf("%w: hit counters belong to another member", ErrChanged)
		}
		at, last := cmp.Or(snap.Taken, snap.ImportedAt), cmp.Or(latest.Taken, latest.ImportedAt)
		if len(seen) == 1 || at.After(last) {
			latest, conflicting = snap, false
		} else if at.Equal(last) && !sameHitObservation(latest, snap) {
			conflicting = true
		}
	}
	if conflicting {
		return hits.Snapshot{}, fmt.Errorf("%w: different hit counters at the same instant", ErrChanged)
	}
	if second == "" {
		return hits.Snapshot{}, fmt.Errorf("%w: hits of %s", ErrNotFound, device)
	}
	return latest, nil
}

func (s *Store) readHits(ctx context.Context, file string) (hits.Snapshot, error) {
	if s.memberCounters {
		if err := bootstrap.CheckManagedPath(s.root, file); err != nil {
			return hits.Snapshot{}, err
		}
	}
	body, err := s.files.Read(ctx, file, maxFile)
	if err != nil {
		return hits.Snapshot{}, fmt.Errorf("filestore: read hits: %w", err)
	}
	var snap hits.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return hits.Snapshot{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return snap, nil
}
