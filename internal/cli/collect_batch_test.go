package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
)

type collectReadFunc func(context.Context, device.Device, cache.Mode) (archive.Observation, error)

func (f collectReadFunc) Read(ctx context.Context, d device.Device, mode cache.Mode) (archive.Observation, error) {
	return f(ctx, d, mode)
}

func collectionFixture(ctx context.Context, t *testing.T, out, diag *bytes.Buffer) (*options, *cobra.Command, []device.Device) {
	t.Helper()
	cmd := &cobra.Command{Use: "collect"}
	cmd.SetContext(ctx)
	cmd.SetOut(out)
	cmd.SetErr(diag)
	o := &options{collectDir: t.TempDir(), collectParallel: 2, timezone: "UTC",
		profile: &bootstrap.Environment{Name: "lab", CacheDir: t.TempDir()},
		deps:    &Deps{Environ: map[string]string{"GATEWORK_DATA_HOME": t.TempDir()}, Stdout: out, Stderr: diag, Now: time.Now}}
	devices := make([]device.Device, 4)
	for i := range devices {
		host := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		devices[i] = device.Device{ID: host.String(), Mgmt: host, Platform: "hillstone"}
	}
	return o, cmd, devices
}

func TestCollectBatchLimitsLiveReadsAndWritesSnapshot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var terminal bytes.Buffer
	o, cmd, devices := collectionFixture(ctx, t, &terminal, &terminal)
	a, err := archive.Open(filepath.Join(o.profile.CacheDir, "configurations"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../../vendors/hillstone/testdata/basic.conf")
	if err != nil {
		t.Fatal(err)
	}
	var started, active atomic.Int32
	ready := make(chan struct{})
	read := collectReadFunc(func(ctx context.Context, d device.Device, mode cache.Mode) (archive.Observation, error) {
		if mode != cache.ModeLive {
			return archive.Observation{}, errors.New("collect tried to use a cache")
		}
		if n := active.Add(1); n > 2 {
			t.Errorf("%d reads exceeded the limit of 2", n)
		}
		defer active.Add(-1)
		// Both workers must reach Read before either can finish.
		if started.Add(1) == 2 {
			close(ready)
		}
		select {
		case <-ctx.Done():
			return archive.Observation{}, ctx.Err()
		case <-ready:
		case <-time.After(6 * time.Second):
			// Bound the rendezvous, not the subsequent snapshot I/O.
			t.Error("concurrent readers did not reach the barrier")
			return archive.Observation{}, context.DeadlineExceeded
		}
		return a.Observe(ctx, d, "", mode, time.Hour, func(context.Context) (string, error) {
			if d.ID == devices[1].ID {
				return "", failure.New(failure.CodeAuth, "fixture login")
			}
			return string(body), nil
		})
	})
	err = o.collectBatch(cmd, read, devices)
	if !errors.Is(err, errCollectIncomplete) || started.Load() != 4 {
		t.Fatalf("calls=%d err=%v, output %s", started.Load(), err, terminal.String())
	}
	out := terminal.String()
	if !strings.Contains(out, "采集快照 4/4  成功 3  失败 1") || !strings.Contains(out, "采集失败：认证失败") {
		t.Fatalf("missing outcome: %q", out)
	}
	_, path, ok := strings.Cut(strings.TrimSuffix(out, "\n"), "\n快照目录 ")
	if !ok || filepath.Dir(path) != o.collectDir {
		t.Fatalf("snapshot directory should be the final line: %q", out)
	}
	dir, err := backup.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(dir.Records()) != len(devices) {
		t.Fatalf("snapshot has %d records", len(dir.Records()))
	}
	for _, d := range devices {
		raw, record, err := dir.Verification().Read(ctx, d.Mgmt)
		if d.ID == devices[1].ID {
			if record.Status == backup.StatusAvailable || raw != "" {
				t.Fatal("failed device supplied snapshot data")
			}
			continue
		}
		if err != nil || record.Status != backup.StatusAvailable || raw != string(body) || record.Source != cache.SourceCollected {
			t.Fatalf("unverified live snapshot for %s (%v): %v", d.ID, record.Status, err)
		}
	}
}

func TestCollectBatchInterruptedIncludesUnstartedTargets(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out, diag bytes.Buffer
	o, cmd, devices := collectionFixture(ctx, t, &out, &diag)
	o.collectParallel, o.json = 1, true
	var calls atomic.Int32
	err := o.collectBatch(cmd, collectReadFunc(func(context.Context, device.Device, cache.Mode) (archive.Observation, error) {
		calls.Add(1)
		cancel()
		return archive.Observation{}, context.Canceled
	}), devices)
	if !errors.Is(err, context.Canceled) || calls.Load() != 1 || !strings.Contains(diag.String(), "采集快照已取消") {
		t.Fatalf("calls=%d err=%v diag=%q", calls.Load(), err, diag.String())
	}
	var doc struct {
		Result struct {
			ID              string `json:"collection_id"`
			Failed, Skipped int
			Path            string
		}
		Freshness []readEvidence
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Result.Failed != 1 || doc.Result.Skipped != 3 || len(doc.Freshness) != len(devices) {
		t.Fatalf("unexpected JSON: %s (%v)", out.String(), err)
	}
	for _, d := range devices {
		m, readErr := environment.LoadMember(t.Context(), filepath.Join(o.deps.layout().DataRoot(), "lab.sqlite"), doc.Result.ID, cache.DeviceKey(d, ""))
		if readErr != nil || !m.Capture.Empty() || m.Receipt.Failure == "" {
			t.Fatalf("missing cancelled device receipt %s in collection %q: %v; publication: %v", d.ID, doc.Result.ID, readErr, err)
		}
	}
	dir, err := backup.Open(t.Context(), doc.Result.Path)
	if err != nil || len(dir.Records()) != len(devices) {
		t.Fatalf("incomplete snapshot: %v", err)
	}
	for _, r := range dir.Records() {
		if r.Status != backup.StatusMissing {
			t.Fatalf("cancelled member status %s", r.Status)
		}
	}
}
