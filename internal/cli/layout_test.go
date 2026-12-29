package cli

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
)

func managedLayout(t *testing.T) bootstrap.Env {
	t.Helper()
	root := filepath.Join(t.TempDir(), "origin")
	env := bootstrap.Env{Home: filepath.Dir(root), App: app, Environ: map[string]string{"GATEWORK_HOME": root, "GATEWORK_ENVIRONMENT": "lab"}}
	if err := os.MkdirAll(env.ConfigDir(), 0700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{filepath.Join(root, "gatework.yml"): "layout_version: 4\n", filepath.Join(env.ConfigDir(), "environment.yml"): "freshness: {runtime: 10m}\n"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func TestManagedJournalRelocation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	env := managedLayout(t)
	origin := env.DataRoot()
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	o := &options{deps: &Deps{Environ: env.Environ}, environmentName: "lab"}
	j := o.journalEnvironment()
	root := env.Paths("").Changes()
	if got, err := j.Resolve(ctx, "", ""); err != nil || got.Root() != root {
		t.Fatalf("resolve %q: %v", got.Root(), err)
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resolve created directory: %v", err)
	}
	if _, err := j.Bind(ctx, env.Home); !errors.Is(err, filestore.ErrHistoricalJournal) {
		t.Fatalf("external journal accepted: %v", err)
	}
	selection, err := j.Bind(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if !selection.Writable() || selection.Root() != root {
		t.Fatalf("unexpected binding %v", selection)
	}
	if err = o.indexChange(cmd, "lab", root, "reviewed-plan", "", ""); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(root, "journal-roots.json"))
	if err != nil || bytes.Contains(body, []byte(origin)) || !bytes.Contains(body, []byte("data/changes/firemon")) {
		t.Fatalf("binding %q: %v", body, err)
	}
	dest := filepath.Join(env.Home, "moved")
	if err = os.Rename(origin, dest); err != nil {
		t.Fatal(err)
	}
	env.Environ["GATEWORK_HOME"] = dest
	j = o.journalEnvironment()
	got, err := j.Resolve(ctx, "", "reviewed-plan")
	if err != nil || got.Root() != env.Paths("").Changes() {
		t.Fatalf("after move %q: %v", got.Root(), err)
	}
	if err = o.indexChange(cmd, "lab", got.Root(), "reviewed-plan", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(origin); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old root recreated: %v", err)
	}
	if err = os.Remove(filepath.Join(got.Root(), "journal-roots.json")); err != nil {
		t.Fatal(err)
	}
	if _, err = j.Bind(ctx, ""); err == nil {
		t.Fatal("lost binding silently recreated")
	}
}

func TestManagedEvidenceOutlivesCache(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	env := managedLayout(t)
	profile, err := env.ReadEnvironment(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	d := device.Device{ID: "edge", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "hillstone"}
	pub := newEnvironmentPublication(profile, d)
	if filepath.Dir(pub.Path()) != filepath.Join(env.Paths("").Changes(), "publications") {
		t.Fatal(pub.Path())
	}
	at := time.Now().UTC()
	if err = pub.Begin(ctx, at); err != nil {
		t.Fatal(err)
	}
	if err = pub.Close(); err != nil {
		t.Fatal(err)
	}
	o := &options{deps: &Deps{Environ: env.Environ}}
	o.store = o.hitsRoot()
	a := o.counterArchive()
	s, err := a.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveHits(ctx, "edge", hits.Snapshot{Firewall: "edge", Taken: at}); err != nil {
		t.Fatal(err)
	}
	if err = os.RemoveAll(filepath.Join(env.EnvironmentDir(""), "cache")); err != nil {
		t.Fatal(err)
	}
	if revision, err := pub.Read(ctx); err != nil || revision.At.IsZero() || revision.Digest != "" {
		t.Fatalf("expected pending marker: %v %v", revision, err)
	}
	if got, err := a.ReadLatest(ctx, "edge"); err != nil || !got.Taken.Equal(at) {
		t.Fatalf("missing observation %v: %v", got, err)
	}
	files, err := filepath.Glob(filepath.Join(env.Paths("").Observations(), "hits", "edge", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("unexpected hit layout %v: %v", files, err)
	}
}

func TestManagedBackupUsesLatestAttempt(t *testing.T) {
	t.Parallel()
	layout := managedLayout(t)
	layout.App = "netops"
	ctx := t.Context()
	for _, name := range []string{"2026-12-20_00-00-00", "2026-12-21_00-00-00"} {
		dir := filepath.Join(layout.Paths("").Batches(), name)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "summary.json"), []byte(`{"schema_version":2,"mode":"backup","final":true,"devices":[]}`), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := latestNetOpsBackup(ctx, layout)
		if err != nil || got != dir {
			t.Fatalf("backup %s: %v", got, err)
		}
	}
}

func TestManagedExportIsIndependent(t *testing.T) {
	t.Parallel()
	env := managedLayout(t)
	ctx := t.Context()
	var terminal bytes.Buffer
	o, cmd, devices := collectionFixture(ctx, t, &terminal, &terminal)
	o.deps.Environ = env.Environ
	o.environmentName = "lab"
	storage, err := env.StorageProfile("lab")
	if err != nil {
		t.Fatal(err)
	}
	o.profile.CacheDir, o.profile.Paths = storage.CacheDir, storage.Paths
	cmd.Flags().String("output", "", "")
	if err := cmd.Flags().Set("output", o.collectDir); err != nil {
		t.Fatal(err)
	}
	a, err := archive.Open(o.profile.Storage().Configurations)
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../../vendors/hillstone/testdata/basic.conf")
	if err != nil {
		t.Fatal(err)
	}
	read := collectReadFunc(func(ctx context.Context, d device.Device, mode cache.Mode) (archive.Observation, error) {
		return a.Observe(ctx, d, "", mode, time.Hour, func(context.Context) (string, error) { return string(body), nil })
	})
	if err := o.collectBatch(cmd, read, devices[:1]); err != nil {
		t.Fatalf("collection: %v (%s)", err, &terminal)
	}
	paths := env.Paths("")
	target, err := os.Readlink(filepath.Join(paths.Collections(), "latest"))
	if err != nil || filepath.Dir(target) != "batches" {
		t.Fatalf("latest %q: %v", target, err)
	}
	for _, root := range []string{o.collectDir, paths.Batches()} {
		path, err := backup.LatestAttempt(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := backup.Open(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := dir.Verification().Read(ctx, devices[0].Mgmt)
		if err != nil || got != string(body) {
			t.Fatalf("bad batch in %s: %v", root, err)
		}
		if root == o.collectDir {
			if err := os.RemoveAll(root); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestManagedRefusesAlternateStorage(t *testing.T) {
	t.Parallel()
	env := managedLayout(t)
	o := &options{settings: env.ConfigPath()}
	for _, setting := range []yamlfile.Settings{{Environment: "other"}, {Snapshots: "elsewhere"}, {Topology: "../../external.yml"}} {
		if err := o.checkManagedPaths(&cobra.Command{}, env, setting); err == nil {
			t.Fatalf("accepted legacy setting: %+v", setting)
		}
	}
	for _, flag := range []string{"hits-dir", "journal"} {
		cmd := &cobra.Command{}
		cmd.Flags().String(flag, "", "")
		if err := cmd.Flags().Set(flag, "elsewhere"); err != nil {
			t.Fatal(err)
		}
		if err := o.checkManagedPaths(cmd, env, yamlfile.Settings{}); err == nil {
			t.Fatalf("accepted --%s", flag)
		}
	}
	dir := env.Paths("").Observations()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "hits")); err != nil {
		t.Fatal(err)
	}
	if err := o.checkManagedPaths(&cobra.Command{}, env, yamlfile.Settings{}); !errors.Is(err, bootstrap.ErrConfig) {
		t.Fatalf("unexpected symlink validation: %v", err)
	}
}

func TestManagedHitsRejectMemberAndLockSymlinks(t *testing.T) {
	t.Parallel()
	env := managedLayout(t)
	o := &options{deps: &Deps{Environ: env.Environ}}
	o.store = o.hitsRoot()
	a := o.counterArchive()
	st, err := a.Open()
	if err != nil {
		t.Fatal(err)
	}
	external := t.TempDir()
	if err := os.Symlink(external, filepath.Join(o.store, "edge")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(o.store, "edge2"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(external, "lock"), filepath.Join(o.store, "edge2", ".write.lock")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"edge", "edge2"} {
		if err := st.SaveHits(t.Context(), name, hits.Snapshot{Firewall: name, Taken: time.Now()}); !errors.Is(err, bootstrap.ErrConfig) {
			t.Fatalf("unsafe counter path %s: %v", name, err)
		}
		if _, err := a.ReadLatest(t.Context(), name); !errors.Is(err, bootstrap.ErrConfig) {
			t.Fatalf("untrusted counter path %s: %v", name, err)
		}
	}
	if files, err := os.ReadDir(external); err != nil || len(files) != 0 {
		t.Fatalf("unexpected files outside root: %v, %v", files, err)
	}
}

func TestManagedDeviceTrustFile(t *testing.T) {
	t.Parallel()
	layout := managedLayout(t)
	o := &options{deps: &Deps{Environ: layout.Environ}, environmentName: "lab"}
	cmd := &cobra.Command{}
	cmd.Flags().StringVar(&o.device.knownHosts, "known-hosts", "", "")
	for _, file := range []string{"", filepath.Join(t.TempDir(), "hosts"), filepath.Join(layout.ConfigDir(), "trusted")} {
		if err := cmd.Flags().Set("known-hosts", file); err != nil {
			t.Fatal(err)
		}
		err := o.checkManagedPaths(cmd, layout, yamlfile.Settings{})
		if (err == nil) != (filepath.Dir(file) == layout.ConfigDir()) {
			t.Fatalf("trust file %q: %v", file, err)
		}
	}
}
