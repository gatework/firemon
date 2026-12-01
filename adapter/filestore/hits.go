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

	"github.com/gatework/firemon/hits"
)

const hitsDir = "hits"

// BindHits attributes an observation to this named snapshot. A declared
// historical fingerprint or a verified live fingerprint always takes precedence.
func (s Snapshot) BindHits(observation hits.Snapshot) (hits.Snapshot, error) {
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
	if err := validName(device); err != nil {
		return err
	}
	dir := filepath.Join(s.root, device, hitsDir)
	if err := s.files.PrepareDirectory(dir); err != nil {
		return fmt.Errorf("filestore: %w", err)
	}
	at := cmp.Or(snap.Taken, snap.ImportedAt)
	if at.IsZero() {
		snap.ImportedAt = time.Now().UTC()
		at = snap.ImportedAt
	}
	// Keep the old second-precision files. The suffix sorts after the
	// legacy filename and distinguishes observations within the second.
	second := at.UTC().Format("20060102T150405Z")
	file := filepath.Join(dir, fmt.Sprintf("%s_%09d.json", second, at.Nanosecond()))
	lock, err := s.files.Lock(ctx, filepath.Join(dir, ".write.lock"))
	if err != nil {
		return fmt.Errorf("filestore: lock hit counters: %w", err)
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	member, err := s.meta(ctx, device)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	member.Device = device
	snap, err = member.BindHits(snap)
	if err != nil {
		return err
	}
	exists, err := s.hitObservationExists(ctx, snap, file, filepath.Join(dir, second+".json"))
	if err != nil || exists {
		return err
	}
	body, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("filestore: encode hits: %w", err)
	}
	if err := s.files.Write(ctx, file, body); err != nil {
		return fmt.Errorf("filestore: write hits: %w", err)
	}
	return nil
}

// hitObservationExists compares both on-disk layouts under the writer lock.
// A second-precision filename may hold a different fractional instant.
func (s *Store) hitObservationExists(ctx context.Context, snap hits.Snapshot, file, legacy string) (bool, error) {
	exists := false
	for _, path := range []string{file, legacy} {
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
		a.Fingerprint == b.Fingerprint && a.MatchesConfig(cmp.Or(b.Vendor, a.Vendor), b.Fingerprint) && a.SameCounters(b)
}

// LatestHits returns the most recent hit counters of a device.
func (s *Store) LatestHits(ctx context.Context, device string) (hits.Snapshot, error) {
	if err := validName(device); err != nil {
		return hits.Snapshot{}, err
	}
	dir := filepath.Join(s.root, device, hitsDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return hits.Snapshot{}, fmt.Errorf("%w: hits of %s", ErrNotFound, device)
	}
	if err != nil {
		return hits.Snapshot{}, fmt.Errorf("filestore: %w", err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return hits.Snapshot{}, fmt.Errorf("%w: hits of %s", ErrNotFound, device)
	}
	slices.Sort(names) // UTC timestamps sort chronologically
	name := names[len(names)-1]
	latest, err := s.readHits(ctx, filepath.Join(dir, name))
	if err != nil {
		return hits.Snapshot{}, err
	}
	// A legacy filename discarded fractional seconds, but its contents
	// retain them. Only that same second can contain a later observation.
	second, _, precise := strings.Cut(name, "_")
	if precise && slices.Contains(names, second+".json") {
		legacy, err := s.readHits(ctx, filepath.Join(dir, second+".json"))
		if err != nil {
			return hits.Snapshot{}, err
		}
		if legacy.Taken.After(cmp.Or(latest.Taken, latest.ImportedAt)) {
			return legacy, nil
		}
	}
	return latest, nil
}

func (s *Store) readHits(ctx context.Context, file string) (hits.Snapshot, error) {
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
