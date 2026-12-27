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

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/archive"
)

func TestEnvironmentSelectionPrecedence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ bound, explicit, process, local, suite, want string }{
		{"bound", "explicit", "process", "local", "suite", "bound"},
		{"", "explicit", "process", "local", "suite", "explicit"},
		{"", "", "process", "local", "suite", "process"},
		{"", "", "", "local", "suite", "local"},
		{"", "", "", "", "suite", "suite"},
		{"", "", "", "", "", "default"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			if tc.suite != "" {
				if err := os.WriteFile(filepath.Join(root, "netops.yml"), []byte("environment: "+tc.suite+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			o := &options{deps: &Deps{operatorEnvironment: tc.bound, Environ: map[string]string{"HOME": root, "GATEWORK_CONFIG_HOME": root, "GATEWORK_ENVIRONMENT": tc.process}}}
			o.read.Environment = tc.explicit
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			settings := o.operatorSettings(yamlfile.Settings{Environment: tc.local})
			env := o.deps.layout()
			if err := o.selectStorage(cmd, env, settings.Environment); err != nil {
				t.Fatal(err)
			}
			if o.toolDir != env.ToolDir(tc.want) {
				t.Errorf("selected directory %s, want environment %s", o.toolDir, tc.want)
			}
		})
	}
}

func TestParserTimeZoneInputs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, flag, process, settings, device, want string
		fallback                                    bool
	}{
		{"flag", "UTC", "Asia/Tokyo", "Asia/Shanghai", "Europe/London", "UTC", false},
		{"process", "", "Asia/Tokyo", "Asia/Shanghai", "Europe/London", "Asia/Tokyo", false},
		{"settings", "", "", "Asia/Shanghai", "Europe/London", "Asia/Shanghai", false},
		{"device", "", "", "", "Europe/London", "Europe/London", false},
		{"explicit UTC", "", "", "", "UTC", "UTC", false},
		{"fallback", "", "", "", "", "UTC", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			o := &options{deps: &Deps{}}
			cmd.Flags().StringVar(&o.timezone, "timezone", "", "")
			if tc.flag != "" {
				if err := cmd.Flags().Set("timezone", tc.flag); err != nil {
					t.Fatal(err)
				}
			}
			getenv := func(k string) string {
				if k == envTimezone {
					return tc.process
				}
				return ""
			}
			if err := o.applyFileDefaults(cmd, "", yamlfile.Settings{Timezone: tc.settings}, getenv); err != nil {
				t.Fatal(err)
			}
			p, err := platformFor(firemon.VendorPaloAlto, o.timezone, nil)
			if err != nil {
				t.Fatal(err)
			}
			raw := "set deviceconfig system hostname edge\n"
			if tc.device != "" {
				raw += "set deviceconfig system timezone " + tc.device + "\n"
			}
			cfg, err := o.configParser(p, o.timezone)(t.Context(), raw)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.TimeZone != tc.want || cfg.TimeZoneFallback != tc.fallback {
				t.Errorf("zone=%q fallback=%v", cfg.TimeZone, cfg.TimeZoneFallback)
			}
		})
	}
}

func TestFailedReadDoesNotParsePartialResponse(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	o, _, devices := collectionFixture(t.Context(), t, &out, &diag)
	o.read.Live = true
	failed := errors.New("session aborted")
	read := collectReadFunc(func(_ context.Context, d device.Device, _ cache.Mode) (archive.Observation, error) {
		return liveConfig(d, time.Now().UTC(), "hostname partial\n"), failed
	})
	loaded, _, err := o.loadConfiguration(t.Context(), read, devices[0], true)
	evidence, ok := errors.AsType[*evidenceReadError](err)
	if !errors.Is(err, failed) || !ok || loaded.Raw != "" || loaded.Firewall != nil || evidence.freshness.Text != "" {
		t.Fatalf("partial response retained: %v", err)
	}
}

func TestArchiveTimeNeedsMatchingReceipt(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.9")}
	now := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	obs := liveConfig(d, now, "hostname edge\n")
	obs.Cached = true
	obs.Receipt.Source, obs.Receipt.Dimensions[0].Source, obs.Receipt.Stored = cache.SourceStored, cache.SourceStored, true
	var row readEvidence
	if err := row.bindRead(obs, d, now, false); err != nil || row.TimeBasis != "archive" {
		t.Fatalf("unverified archive time: %q, %v", row.TimeBasis, err)
	}
	attempt := liveConfig(d, now, obs.Text)
	attempt.Receipt.Stored = true
	obs.Attempt = &cache.Status{Receipt: attempt.Receipt}
	if err := row.bindRead(obs, d, now, false); err != nil || row.TimeBasis != "observation" {
		t.Fatalf("verified observation: %q, %v", row.TimeBasis, err)
	}
	obs.Receipt.Dimensions[0].ObservedAt = now.Add(-time.Hour)
	if err := row.bindRead(obs, d, now, false); err == nil {
		t.Fatal("accepted contradictory cached receipt")
	}
}
