package filestore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"
)

// ErrPending means a physical write may have changed the last known running configuration.
var ErrPending = errors.New("当前运行配置待核验")

// LockObservation serializes sampling a live physical member with writes to
// that member. The separate manifest lock still guards atomic publication.
func (s *Store) LockObservation(ctx context.Context, name string) (io.Closer, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	dir := filepath.Join(s.root, name)
	if err := s.files.PrepareDirectory(dir); err != nil {
		return nil, err
	}
	return s.files.Lock(ctx, filepath.Join(dir, ".observation.lock"))
}

// MarkPending keeps the prior observation, but prevents current queries from
// trusting it between the first possible device write and verified readback.
func (s *Store) MarkPending(ctx context.Context, expected Snapshot, host string, at time.Time) (_ Snapshot, err error) {
	if err := ValidateName(expected.Device); err != nil {
		return Snapshot{}, err
	}
	if expected.revision == "" {
		return Snapshot{}, ErrChanged
	}
	dir := filepath.Join(s.root, expected.Device)
	lock, err := s.files.Lock(ctx, filepath.Join(dir, ".write.lock"))
	if err != nil {
		return Snapshot{}, err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	m, err := s.meta(ctx, expected.Device)
	if err != nil {
		return Snapshot{}, err
	}
	if m.revision != expected.revision {
		return Snapshot{}, ErrChanged
	}
	if m.Host, err = BindHost(m.Host, host); err != nil {
		return Snapshot{}, err
	}
	m.PendingSince = at.UTC()
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Snapshot{}, fmt.Errorf("filestore: encode current observation: %w", err)
	}
	if err := s.files.Write(ctx, filepath.Join(dir, metaFile), body); err != nil {
		return Snapshot{}, err
	}
	m.revision = digest(body)
	return m.Snapshot, nil
}
