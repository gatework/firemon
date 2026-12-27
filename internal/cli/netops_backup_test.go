package cli

import (
	"os"
	"path/filepath"
	"testing"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"
)

func TestSearchBackupUsesOneCompletedConfigurationBatch(t *testing.T) {
	t.Parallel()
	layout := nbootstrap.Env{Home: t.TempDir(), App: "netops", Environ: map[string]string{}}
	root := filepath.Join(layout.DataRoot(), "netops")
	write := func(root, name, file, body string) string {
		t.Helper()
		dir := filepath.Join(root, "runs", name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	check := func(want string) {
		t.Helper()
		got, err := latestNetOpsBackup(t.Context(), layout)
		if got != want || err != nil {
			t.Fatalf("backup %q, want %q: %v", got, want, err)
		}
	}
	const legacy = `{"schema":"netops/v1","result":{"operation":"backup.run","targets":[]}}`
	old := write(root, "2026-11-01_10-00-00", "report.json", legacy)
	write(root, "2026-11-01_10-01-00", "report.json", `{"result":{"operation":"collect.runtime"}}`)
	check(old)
	open := write(root, "2026-11-01_10-02-00", "summary.json", `{"schema_version":2,"mode":"backup","final":false}`)
	check(old)
	if err := os.WriteFile(filepath.Join(open, "summary.json"), []byte(`{"schema_version":2,"mode":"backup","final":true,"devices":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	check(open)
	newer := write(root, "2026-11-01_10-03-00", "report.json", legacy)
	check(newer)
	if err := os.MkdirAll(layout.CollectionDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	check("")
	layout.Environ["GATEWORK_COLLECTIONS_DIR"] = t.TempDir()
	check("")
	explicit := write(layout.CollectionDir(), "2026-11-01_09-00-00", "report.json", legacy)
	check(explicit)
}
