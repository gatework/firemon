// Package corpus discovers local backups for offline conformance tests.
// Neither data, file names nor errors from parsers belong in test reports.
package corpus

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/parse"
)

// File contains one private input, valid only inside a check.
type File struct {
	Path     string
	Data     []byte
	Platform string
}

var panRules = regexp.MustCompile(`(?m)^set (?:vsys (?:"[^"\n]+"|[^ \n]+) )?(?:pre-|post-)?rulebase security rules `)

// Identify uses native markers independent of platform auto-detection.
func Identify(raw []byte) string {
	if bytes.HasPrefix(raw, []byte("Version 5.")) || bytes.Contains(raw, []byte("\nVersion 5.")) {
		return "hillstone"
	}
	if bytes.Contains(raw, []byte("rulebase security rules ")) && panRules.Match(raw) {
		return "paloalto"
	}
	return ""
}

// Scan visits every recognized, regular text file in directory order. Counts
// are intentionally keyed only by fixed diagnostic names.
// The opaque second result binds every stage to the same bytes, in
// directory order. It must never be written to the public report.
func Scan(dir string, visit func(File) bool) (map[string]int, string) {
	manifest := evidence.NewHasher("firemon-corpus-v1")
	c := map[string]int{"devices": 0, "failures": 0}
	root, err := filepath.Abs(dir)
	if err != nil || dir == "" {
		c["failures"]++
		return c, ""
	}
	base, err := os.OpenRoot(root)
	if err != nil {
		c["failures"]++
		return c, ""
	}
	defer base.Close()
	entries, err := fs.ReadDir(base.FS(), ".")
	if err != nil {
		c["failures"]++
		return c, ""
	}
	for _, entry := range entries {
		if !strings.EqualFold(filepath.Ext(entry.Name()), ".txt") {
			continue
		}
		c["files"]++
		if !entry.Type().IsRegular() {
			c["non_regular"]++
			continue
		}
		path := filepath.Join(root, entry.Name())
		data, ok := read(base, entry.Name())
		if !ok {
			c["read_errors"]++
			c["failures"]++
			continue
		}
		p := Identify(data)
		if p == "" {
			c["unrecognized"]++
			continue
		}
		manifest.String(entry.Name(), string(evidence.DigestOf(data)))
		c["devices"]++
		c[p]++
		if !checked(File{Path: path, Data: data, Platform: p}, visit, c) {
			c["failures"]++
		}
	}
	return c, string(manifest.Sum())
}

func read(root *os.Root, path string) ([]byte, bool) {
	info, err := root.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > parse.DefaultMaxBytes {
		return nil, false
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, parse.DefaultMaxBytes+1))
	return data, err == nil && len(data) <= parse.DefaultMaxBytes
}

func checked(f File, visit func(File) bool, c map[string]int) (ok bool) {
	defer func() {
		if recover() != nil {
			c["panics"]++
			ok = false
		}
	}()
	return visit(f)
}

// Check runs a private test covering both platforms.
func Check(tb testing.TB, visit func(File, map[string]int) bool) {
	tb.Helper()
	CheckPlatform(tb, "", visit)
}

// CheckPlatform limits a native parser test to one platform. A missing
// platform is a visible skip. A requested corpus with no devices fails.
func CheckPlatform(tb testing.TB, platform string, visit func(File, map[string]int) bool) {
	tb.Helper()
	dir := os.Getenv("FIREMON_CORPUS")
	if dir == "" {
		tb.Skip("FIREMON_CORPUS not set")
	}
	c := map[string]int{"devices": 0}
	stats, digest := Scan(dir, func(f File) bool {
		if platform != "" && f.Platform != platform {
			return true
		}
		c["devices"]++
		return visit(f, c)
	})
	if expected := os.Getenv("FIREMON_CORPUS_EXPECTED"); expected != "" && digest != expected {
		c["input_changed"]++
		c["failures"]++
	}
	c["failures"] += stats["failures"]
	for _, k := range []string{"files", "unrecognized", "non_regular", "read_errors", "panics"} {
		if stats[k] > 0 {
			c[k] += stats[k]
		}
	}
	if stats["devices"] == 0 {
		c["failures"]++
	}
	raw, err := json.Marshal(c)
	if err != nil {
		tb.Fatal("encoding aggregate counts failed")
	}
	tb.Logf("corpus %s", raw)
	if c["failures"] != 0 {
		tb.Fail()
	} else if c["devices"] == 0 {
		tb.Skip("platform not represented")
	}
}
