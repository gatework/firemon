package corpus_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/firemon/internal/corpus"
)

func TestScan(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for file, body := range map[string]string{
		"a.TXT":  "Version 5.6\n",
		"b.txt":  "set rulebase security rules early action deny\n",
		"c.txt":  "header\nset vsys vsys2 rulebase security rules isolated action deny",
		"d.txt":  "a banner containing Version 5.5",
		"e.conf": "Version 5.5",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "a.TXT"), filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder.txt"), 0700); err != nil {
		t.Fatal(err)
	}
	n := 0
	got, digest := corpus.Scan(dir, func(f corpus.File) bool {
		n++
		if n == 1 {
			panic("do not log private information")
		}
		if f.Platform != "paloalto" || !filepath.IsAbs(f.Path) {
			t.Fatal("bad file identity")
		}
		return n != 2
	})
	for k, want := range map[string]int{"files": 6, "non_regular": 2, "unrecognized": 1, "devices": 3, "hillstone": 1, "paloalto": 2, "panics": 1, "failures": 2} {
		if got[k] != want {
			t.Errorf("%s=%d, want %d", k, got[k], want)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "a.TXT"), []byte("Version 5.7"), 0600); err != nil {
		t.Fatal(err)
	}
	_, changed := corpus.Scan(dir, func(corpus.File) bool { return true })
	if digest == "" || digest == changed {
		t.Error("input drift with identical counts")
	}
	if n != 3 {
		t.Error("one failure stopped later checks")
	}
}
