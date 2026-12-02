package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"

	"github.com/spf13/cobra"
)

// TestLayout uses HOME, so it does not run in parallel.
func TestLayout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".gatework")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "firemon.yml"), []byte("timezone: Asia/Shanghai\ninventory: firemon/inventory.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("FIREMON_PASSWORD=file\nFIREMON_ENABLE_PASSWORD=file\nFIREMON_TIMEZONE=UTC\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	process := map[string]string{"FIREMON_PASSWORD": "process"}
	getenv := func(k string) string { return process[k] }

	if got := gatework(getenv).Discover(); got != filepath.Join(dir, "firemon.yml") {
		t.Errorf("settings discovered at %q", got)
	}
	data := filepath.Join(home, ".local", "share", "gatework", "firemon")
	if got := defaultStore(getenv); got != filepath.Join(data, "snapshots") {
		t.Errorf("store %q", got)
	}
	if got := defaultJournalRoot(getenv); got != filepath.Join(data, "deploy") {
		t.Errorf("journal %q", got)
	}

	o := &options{deps: &Deps{Getenv: getenv}}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.Flags().String("env-file", "", "")
	cmd.Flags().String("inventory", "", "")
	cmd.Flags().String("timezone", "", "")
	cmd.Flags().String("store", "", "")
	if err := o.resolveDefaults(cmd); err != nil {
		t.Fatal(err)
	}
	if o.timezone != "UTC" || o.store != filepath.Join(data, "snapshots") ||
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
