// Command corpus runs the offline conformance suites and emits aggregate counts only.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
)

type report struct {
	Schema  string  `json:"schema"`
	Binary  string  `json:"binary_sha256"`
	Batches []batch `json:"batches"`
	Passed  bool    `json:"passed"`
}
type batch struct {
	Inventory map[string]int    `json:"inventory"`
	Stages    map[string]*stage `json:"stages"`
	Elapsed   time.Duration     `json:"elapsed_ns"`
	Passed    bool              `json:"passed"`
}

func main() {
	machine := flag.Bool("json", false, "write aggregate JSON")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	ok := run(ctx, *machine, os.Stdout)
	stop()
	if !ok {
		os.Exit(1)
	}
}

func run(ctx context.Context, machine bool, out io.Writer) bool {
	dirs, err := directories(os.Getenv("FIREMON_CORPUS"), os.Getenv("FIREMON_CORPUS_LIST"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "set FIREMON_CORPUS or FIREMON_CORPUS_LIST to a valid input")
		return false
	}
	bin := os.Getenv("FIREMON_BIN")
	if bin == "" {
		home, _ := os.UserHomeDir()
		scratch, err := buildDir(bootstrap.Env{App: "firemon", Home: home, Environ: bootstrap.Environ(os.Environ())})
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot create private build directory")
			return false
		}
		defer os.RemoveAll(scratch)
		bin = filepath.Join(scratch, "firemon")
		if exec.CommandContext(ctx, "go", "build", "-o", bin, "./cmd/firemon").Run() != nil {
			fmt.Fprintln(os.Stderr, "cannot build CLI")
			return false
		}
	}
	bin, err = filepath.Abs(bin)
	if err != nil {
		return false
	}
	digest := checksum(bin)
	if digest == "" {
		fmt.Fprintln(os.Stderr, "cannot read CLI")
		return false
	}
	r := report{Schema: "firemon.corpus.v1", Binary: digest, Passed: true}
	var previous inventory
	for _, dir := range dirs {
		started := time.Now()
		stats, current, manifest := inventoryOf(ctx, dir, previous)
		stages, ok := replay(ctx, bin, dir, manifest, stats)
		b := batch{Inventory: stats, Stages: stages, Elapsed: time.Since(started), Passed: ok && checksum(bin) == digest}
		r.Batches = append(r.Batches, b)
		r.Passed = r.Passed && b.Passed
		previous = current
		if ctx.Err() != nil {
			r.Passed = false
			break
		}
	}
	if machine {
		return json.NewEncoder(out).Encode(r) == nil && r.Passed
	}
	fmt.Fprintf(out, "firemon CLI sha256=%s\n", digest)
	for i, b := range r.Batches {
		fmt.Fprintf(out, "batch=%d passed=%t elapsed=%s %v\n", i+1, b.Passed, b.Elapsed.Round(time.Millisecond), b.Inventory)
		for _, check := range suites {
			s := b.Stages[check.name]
			fmt.Fprintf(out, "  %-16s %-12s %v\n", check.name, s.Status, s.Counts)
		}
	}
	return r.Passed
}

func checksum(path string) string {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return ""
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func directories(single, list string) ([]string, error) {
	if (single == "") == (list == "") {
		return nil, os.ErrInvalid
	}
	dirs := []string{single}
	if list != "" {
		root, err := os.OpenRoot(filepath.Dir(list))
		if err != nil {
			return nil, err
		}
		defer root.Close()
		raw, err := root.ReadFile(filepath.Base(list))
		if err != nil || json.Unmarshal(raw, &dirs) != nil || len(dirs) == 0 {
			return nil, os.ErrInvalid
		}
	}
	for i, d := range dirs {
		if d == "" || list != "" && !filepath.IsAbs(d) {
			return nil, os.ErrInvalid
		}
		a, err := filepath.Abs(d)
		if err != nil {
			return nil, err
		}
		dirs[i] = a
	}
	return dirs, nil
}

// Offline replay can run without an installation. In a managed environment
// build only inside its provisioned run directory, never a fallback location.
func buildDir(env bootstrap.Env) (string, error) {
	dir := env.TempDir("")
	if env.Managed() {
		layout, err := bootstrap.ResolveLayout(env)
		if err != nil {
			return "", err
		}
		if dir == "" {
			return "", os.ErrInvalid
		}
		if err := bootstrap.CheckManagedPath(layout.Root(), dir); err != nil {
			return "", err
		}
	}
	return os.MkdirTemp(dir, "firemon-corpus-*")
}
