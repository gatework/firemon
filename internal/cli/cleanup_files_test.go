package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
)

func TestCleanupFilesKeepEachReviewedScript(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	item := func(name string) review {
		return review{Devices: []inventory.Device{{Name: name}}, Script: &design.Script{
			Commands: []string{"delete " + name, "done"}, Rollback: []string{"restore " + name, "done"},
		}}
	}
	batch := []review{item("a b"), item("a_b"), item(cleanupStem("a b")), item(strings.Repeat("站", 80)), item("."), item("..")}
	if err := writeCleanups(t.Context(), dir, batch); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range batch {
		if len(r.Files) != 2 {
			t.Fatalf("wrote %v", r.Files)
		}
		for i, lines := range [][]string{r.Script.Commands, r.Script.Rollback} {
			path := r.Files[i]
			rel, err := filepath.Rel(dir, path)
			if err != nil || !filepath.IsLocal(rel) {
				t.Fatalf("script outside output directory: %q", path)
			}
			if seen[strings.ToLower(path)] {
				t.Fatalf("devices share %s", path)
			}
			seen[strings.ToLower(path)] = true
			body, err := os.ReadFile(path)
			if err != nil || string(body) != strings.Join(lines, "\n")+"\n" {
				t.Fatalf("wrong device content in %s: %q, %v", path, body, err)
			}
		}
	}
	if filepath.Base(batch[1].Files[0]) != "a_b-cleanup.txt" {
		t.Fatalf("ordinary device name changed: %v", batch[1].Files)
	}
	single := []review{item("a b")}
	if err := writeCleanups(t.Context(), dir, single); err != nil || !slices.Equal(single[0].Files, batch[0].Files) {
		t.Fatalf("single selection paths %v, batch %v: %v", single[0].Files, batch[0].Files, err)
	}
	// Refuse a conflicting ordinary spelling both within a batch and
	// across separate invocations, before replacing even its first file.
	for _, conflicting := range [][]review{{item("unrelated"), item("Edge"), item("edge")}, {item("unrelated"), item("A_B")}} {
		if err := writeCleanups(t.Context(), dir, conflicting); err == nil {
			t.Fatal("case collision accepted")
		}
	}
	if entries, err := filepath.Glob(filepath.Join(dir, "unrelated-*.txt")); err != nil || len(entries) != 0 {
		t.Fatalf("a conflicted batch started writing: %v, %v", entries, err)
	}
	if body, err := os.ReadFile(batch[1].Files[0]); err != nil || string(body) != "delete a_b\ndone\n" {
		t.Fatalf("existing script changed: %q, %v", body, err)
	}
}
