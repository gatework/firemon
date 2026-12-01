package filestore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gatework/firemon/hits"
)

const hitsDir = "hits"

// SaveHits stores one collection of a device's rule hit counters; earlier
// collections are kept, so that the observation window can grow.
func (s *Store) SaveHits(ctx context.Context, device string, snap hits.Snapshot) error {
	if err := validName(device); err != nil {
		return err
	}
	dir := filepath.Join(s.root, device, hitsDir)
	if err := s.files.PrepareDirectory(dir); err != nil {
		return fmt.Errorf("filestore: %w", err)
	}
	body, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return fmt.Errorf("filestore: encode hits: %w", err)
	}
	second := snap.Taken.UTC().Format("20060102T150405Z")
	legacy := filepath.Join(dir, second+".json")
	old, err := s.readHits(ctx, legacy)
	if err == nil && old.Taken.Equal(snap.Taken) {
		return sameHits(old, snap)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%09d.json", second, snap.Taken.Nanosecond()))
	tmp, err := os.CreateTemp(dir, ".hits-*")
	if err != nil {
		return fmt.Errorf("filestore: create hit snapshot: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("filestore: close temporary hit snapshot: %w", err)
	}
	if err := s.files.Write(ctx, tmp.Name(), body); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("filestore: publish hits: %w", err)
		}
		old, err := s.readHits(ctx, path)
		if err != nil {
			return err
		}
		return sameHits(old, snap)
	}
	return nil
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
	slices.Sort(names)
	last := names[len(names)-1]
	latest, err := s.readHits(ctx, filepath.Join(dir, last))
	if err != nil {
		return hits.Snapshot{}, err
	}
	// A legacy name sorts after fractional names in its second, but the
	// observation inside it can be earlier or later than the new files.
	if len(names) > 1 && len(last) == len("20060102T150405Z.json") {
		prev := names[len(names)-2]
		if strings.HasPrefix(prev, strings.TrimSuffix(last, ".json")+"-") {
			other, err := s.readHits(ctx, filepath.Join(dir, prev))
			if err != nil {
				return hits.Snapshot{}, err
			}
			if other.Taken.After(latest.Taken) {
				return other, nil
			}
		}
	}
	return latest, nil
}

func sameHits(a, b hits.Snapshot) error {
	// Compare their canonical JSON, including the original counter order.
	left, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("filestore: encode existing hit snapshot: %w", err)
	}
	right, err := json.Marshal(b)
	if err != nil {
		return fmt.Errorf("filestore: encode imported hit snapshot: %w", err)
	}
	if !bytes.Equal(left, right) {
		return fmt.Errorf("filestore: conflicting hit counters at %s", a.Taken)
	}
	return nil
}

func (s *Store) readHits(ctx context.Context, path string) (hits.Snapshot, error) {
	body, err := s.files.Read(ctx, path, maxFile)
	if err != nil {
		return hits.Snapshot{}, fmt.Errorf("filestore: read hits: %w", err)
	}
	var snap hits.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return hits.Snapshot{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return snap, nil
}
