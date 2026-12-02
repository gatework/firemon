package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

func TestSnapshotRefreshDoesNotReplaceConcurrentCollection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	o := &options{store: t.TempDir(), device: deviceFlags{host: "192.0.2.1"}, deps: &Deps{Now: time.Now}}
	s, err := bootstrap.OpenSnapshots(o.store)
	if err != nil {
		t.Fatal(err)
	}
	snap := filestore.Snapshot{Device: "edge", Host: o.device.host, Config: &firemon.Config{Vendor: firemon.VendorHillstone}, Raw: "baseline"}
	if _, err := s.Save(ctx, snap); err != nil {
		t.Fatal(err)
	}
	refresh := o.snapshotRefresh(ctx, "", bootstrap.Platform{Vendor: snap.Config.Vendor})
	if refresh == nil {
		t.Fatal("snapshot was not selected")
	}
	snap.Raw = "independent collection"
	if _, err := s.Save(ctx, snap); err != nil {
		t.Fatal(err)
	}
	if ok, err := refresh(ctx, snap.Config, "earlier device readback"); ok || !errors.Is(err, filestore.ErrChanged) {
		t.Fatalf("stale refresh: updated %t, %v", ok, err)
	}
	if raw, err := s.Raw(ctx, snap.Device); err != nil || raw != snap.Raw {
		t.Fatalf("selected snapshot: %q, %v", raw, err)
	}
}

func TestApplyPreviewShowsTargetAndTransactionBeforeWriting(t *testing.T) {
	t.Parallel()
	for _, vendor := range []firemon.Vendor{firemon.VendorPaloAlto, firemon.VendorHillstone} {
		t.Run(vendor.String(), func(t *testing.T) {
			t.Parallel()
			platform, err := bootstrap.Lookup(vendor, time.UTC, nil)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := workflow.FromConfig(&firemon.Config{Vendor: vendor, Hostname: "edge"})
			if err != nil {
				t.Fatal(err)
			}
			loaded.Host = "192.0.2.1"
			prop := workflow.Proposal{Plan: &design.Plan{Kind: design.PlanKindAccess, Status: design.StatusChange, Verified: true, Changes: []design.Change{design.AddRule{}}}, Script: design.Script{Commands: []string{"first", "second"}, Rollback: []string{"undo"}}}
			cmd := &cobra.Command{}
			var out, diag bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&diag)
			for _, asJSON := range []bool{false, true} {
				diag.Reset()
				if err := previewDeployment(cmd, asJSON, true, 0, prop, loaded, platform); err != nil {
					t.Fatal(err)
				}
				wire := strings.Join(platform.DeployCommands(prop.Script), "\n") + "\n"
				if out.Len() != 0 || !strings.Contains(diag.String(), "edge(192.0.2.1)") || !strings.HasSuffix(diag.String(), wire) {
					t.Fatalf("apply JSON=%t: stdout %q stderr %q", asJSON, out.String(), diag.String())
				}
			}
		})
	}
}

func TestDeployRejectsUnknownApplicationBeforeDesign(t *testing.T) {
	t.Parallel()
	platform, err := bootstrap.Lookup(firemon.VendorPaloAlto, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := workflow.FromConfig(&firemon.Config{Vendor: platform.Vendor})
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	var diag bytes.Buffer
	cmd.SetErr(&diag)
	in := intentFlags{trafficFlags: trafficFlags{src: "192.0.2.1", dst: "192.0.2.20", service: "app:unknown-app"}}
	prop, err := (&options{}).deployProposal(cmd, in, loaded, platform, nil)
	if _, ok := errors.AsType[*usageError](err); !ok || prop.Plan != nil || !strings.Contains(diag.String(), "app:unknown-app") {
		t.Errorf("unknown application produced plan %t, diagnostics %q, error %v", prop.Plan != nil, diag.String(), err)
	}
}
