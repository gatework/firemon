//go:build integration

package main_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon/internal/corpus"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
)

func initLab(t *testing.T, home string) string {
	t.Helper()
	dir, err := prepareLab(home)
	if err != nil {
		t.Fatal("creating environment directory failed")
	}
	return dir
}

// importMember archives one pilot configuration under a synthetic physical identity.
func (p binaryProbe) importMember(t *testing.T, path, platform, name string, flags ...string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("reading backup failed")
	}
	copyPath, err := p.prepare(raw, platform, name)
	if err != nil {
		t.Fatal("preparing pilot configuration failed")
	}
	r, ok := p.importBackup(t, filepath.Dir(copyPath), flags...)
	if !ok {
		t.Fatal("importing configuration snapshot failed")
	}
	return r.Snapshot
}

func TestSyntheticReplay(t *testing.T) {
	t.Parallel()
	bin := testBinary(t)
	t.Run("independent failures", func(t *testing.T) {
		t.Parallel()
		p := binaryProbe{bin: bin, work: t.TempDir()}
		// Both output destinations are blocked. A failed cleanup must not
		// suppress the migration failure for the same source.
		for _, name := range []string{"cleanup", "migration"} {
			if os.WriteFile(filepath.Join(p.work, name), nil, 0600) != nil {
				t.Fatal("preparing blocked outputs failed")
			}
		}
		counts := map[string]int{}
		if p.checkBackup(t, syntheticBackup(t, "hillstone"), counts) || counts["cleanup_status"] != 1 || counts["migration_status"] != 1 {
			t.Errorf("expected two independent failures: %v", counts)
		}
	})
	for _, platform := range []string{"hillstone", "paloalto"} {
		t.Run(platform, func(t *testing.T) {
			t.Parallel()
			f := syntheticBackup(t, platform)
			p := binaryProbe{bin: bin, work: t.TempDir()}
			counts := map[string]int{}
			if !p.checkBackup(t, f, counts) || counts["rules"] == 0 {
				t.Fatalf("synthetic replay failed: %v", counts)
			}
			if platform == "hillstone" {
				checkObservedBackup(t, p, f.Data, counts)
			}
		})
	}
}

func syntheticBackup(t *testing.T, platform string) corpus.File {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vendors", platform, "testdata", "basic.conf"))
	if err != nil {
		t.Fatal("reading synthetic configuration failed")
	}
	return corpus.File{Data: raw, Platform: platform}
}

// Only synthetic input is eligible for a locally generated collector receipt.
func checkObservedBackup(t *testing.T, p binaryProbe, raw []byte, counts map[string]int) {
	t.Helper()
	ctx := t.Context()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal("creating synthetic store failed")
	}
	d := device.Device{ID: "member", Name: "member", Mgmt: netip.MustParseAddr("192.0.2.30"), Platform: "hillstone"}
	if backup.Begin(ctx, st, []device.Device{d}) != nil {
		t.Fatal("starting synthetic backup failed")
	}
	at := time.Unix(1700000000, 0).UTC()
	row, err := backup.Save(ctx, st, d, raw, at, cache.SourceCollected)
	if err != nil || backup.Finish(ctx, st, []backup.FileReceipt{row}) != nil {
		t.Fatal("writing synthetic backup failed")
	}
	r, ok := p.importBackup(t, st.Root())
	if !ok || r.Updated == nil || *r.Updated != 1 || r.Members[0].Source != cache.SourceCollected ||
		r.Members[0].TimeBasis != "observation" || !r.Members[0].ObservedAt.Equal(at) {
		t.Fatal("missing synthetic observation evidence")
	}
	if failure := p.sameHealth(t, r.Snapshot, counts["rules"], counts, "--environment", "lab", "--offline"); failure != "" {
		t.Fatalf("observed cache replay failed at %s", failure)
	}
}
