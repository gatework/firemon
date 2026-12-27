package cli

import (
	"database/sql"
	"errors"
	"io/fs"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/environment"

	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"

	"github.com/spf13/cobra"
)

// TestLayout uses HOME, so it does not run in parallel.
func TestInjectedHomeOwnsChangeIndex(t *testing.T) {
	ambient, injected, fromGetenv := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("HOME", ambient)
	for _, tc := range []struct {
		name    string
		environ map[string]string
		getenv  func(string) string
		want    string
	}{
		{"environ", map[string]string{"HOME": injected}, nil, injected},
		{"getenv", map[string]string{"HOME": injected}, func(k string) string {
			if k == "HOME" {
				return fromGetenv
			}
			return ""
		}, fromGetenv},
		{"process", nil, nil, ambient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := &Deps{Environ: tc.environ, Getenv: tc.getenv}
			o := &options{deps: deps}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			journal := filepath.Join(deps.layout().ToolDir("lab"), "deploy")
			if err := o.indexChange(cmd, "lab", journal, tc.name, "", ""); err != nil {
				t.Fatal(err)
			}
			for _, home := range []string{ambient, injected, fromGetenv} {
				path := filepath.Join(bootstrap.VersionedDir(filepath.Join(home, ".local", "share", "gatework")), "lab.sqlite")
				err := environment.Read(t.Context(), path, func(db *sql.DB) error {
					var plan string
					return db.QueryRowContext(t.Context(), "SELECT plan_id FROM v1_plans WHERE plan_id=?", tc.name).Scan(&plan)
				})
				if home == tc.want && err != nil || home != tc.want && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("index in %s: %v", home, err)
				}
			}
		})
	}
}

func TestLayout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".gatework")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "firemon.yml"), []byte("timezone: Asia/Shanghai\ntopology: firemon/inventory.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("FIREMON_PASSWORD=file\nFIREMON_ENABLE_PASSWORD=file\nFIREMON_TIMEZONE=UTC\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	process := map[string]string{"FIREMON_PASSWORD": "process"}
	getenv := func(k string) string { return process[k] }

	if got := (&Deps{Getenv: getenv}).layout().Discover(); got != filepath.Join(dir, "firemon.yml") {
		t.Errorf("settings discovered at %q", got)
	}
	data := filepath.Join(bootstrap.VersionedDir(filepath.Join(home, ".local", "share", "gatework")), "environments", "default", "tools", "firemon")
	o := &options{deps: &Deps{Getenv: getenv}}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.Flags().String("env-file", "", "")
	cmd.Flags().String("topology", "", "")
	cmd.Flags().String("timezone", "", "")
	cmd.Flags().String("hits-dir", "", "")
	if err := o.resolveDefaults(cmd); err != nil {
		t.Fatal(err)
	}
	if o.timezone != "UTC" || o.store != filepath.Join(data, "hits") ||
		o.inventoryFile != filepath.Join(dir, "firemon", "inventory.yaml") {
		t.Errorf("defaults timezone=%q store=%q inventory=%q", o.timezone, o.store, o.inventoryFile)
	}
	if got := o.deps.Getenv("FIREMON_PASSWORD"); got != "process" {
		t.Errorf("process environment must win, got %q", got)
	}
	if got := o.deps.Getenv("FIREMON_ENABLE_PASSWORD"); got != "file" {
		t.Errorf("credentials file not overlaid, got %q", got)
	}
}

func TestTicketDeadlineAcrossTimezones(t *testing.T) {
	t.Parallel()
	firewalls := make(map[string]*firemon.Firewall)
	for _, zone := range []string{"Asia/Tokyo", "Europe/London"} {
		location, err := time.LoadLocation(zone)
		if err != nil {
			t.Fatal(err)
		}
		fw, err := firemon.Compile(&firemon.Config{Vendor: firemon.VendorHillstone, Location: location})
		if err != nil {
			t.Fatal(err)
		}
		firewalls[zone] = fw
	}
	operator := options{timezone: "UTC", deps: &Deps{Now: func() time.Time { return time.Unix(0, 0) }}}
	tokyo := inventory.Crossing{Cluster: "Asia/Tokyo"}
	both := []inventory.Crossing{tokyo, {Cluster: "Europe/London"}}
	for _, tc := range []struct {
		text, utc string
		crossings []inventory.Crossing
	}{
		{"2027-03-15", "2027-03-15T14:59:00Z", []inventory.Crossing{tokyo}},
		{"2027-03-15", "2027-03-15T23:59:00Z", both},
		{"2027-03-15T12:30:00-03:00", "2027-03-15T15:30:00Z", both},
	} {
		got, err := operator.untilTime(tc.text, firewalls, tc.crossings)
		if err != nil || got.UTC().Format(time.RFC3339) != tc.utc {
			t.Errorf("%s on %d crossings: %s, %v", tc.text, len(tc.crossings), got.UTC(), err)
		}
	}
}
