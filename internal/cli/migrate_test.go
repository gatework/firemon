package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMigrationPublication(t *testing.T) {
	t.Parallel()
	for _, blocked := range []string{"commands.txt", "report.txt"} {
		t.Run(blocked, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, blocked), 0o700); err != nil {
				t.Fatal(err)
			}
			other := "commands.txt"
			if blocked == other {
				other = "report.txt"
			}
			path := filepath.Join(dir, other)
			if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := writeMigration(t.Context(), dir, []string{"new command"}, "new report"); err == nil {
				t.Fatal("published into an occupied destination")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "previous" {
				t.Fatalf("previous artifact after failed export: %q, %v", data, err)
			}
		})
	}
}
