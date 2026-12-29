package netconnector

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/gatework/netops/v2/admission"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/ops"
)

type readProbe struct {
	calls    int
	observed admission.Snapshot
}

func (p *readProbe) CheckCredentials(context.Context, device.Device) error {
	p.calls++
	return nil
}

func (p *readProbe) Open(ctx context.Context, _ device.Device, _ func(context.Context, ops.Session) error) (error, error) {
	p.calls++
	p.observed, _ = admission.Current(ctx)
	return nil, nil
}

func TestReadPortChecksTargetAndSharesAdmission(t *testing.T) {
	t.Parallel()
	probe := new(readProbe)
	profile := bootstrap.Environment{Paths: bootstrap.EnvironmentPaths{Dir: t.TempDir()}}
	port := readPort{dialer: probe, profile: profile}
	denied := errors.New("target changed")
	ctx := collection.WithTargetGuard(t.Context(), func([]device.Device) error { return denied })
	d := device.Device{ID: "fw"}
	if err := port.CheckCredentials(ctx, d); !errors.Is(err, denied) {
		t.Fatal(err)
	}
	if err, _ := port.Open(ctx, d, nil); !errors.Is(err, denied) || probe.calls != 0 {
		t.Fatal("unapproved target reached device port")
	}
	if _, err := os.Stat(profile.Paths.AdmissionDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("denial registered a job", err)
	}
	if err, _ := port.Open(t.Context(), d, nil); err != nil || probe.observed.Module != "firemon" || probe.observed.Parallel != 1 {
		t.Fatalf("unbound read: %v %+v", err, probe.observed)
	}
	batch, finish, err := bootstrap.BeginCollection(t.Context(), &profile, "firemon", "firemon", 3)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	parent, _ := admission.Current(batch)
	if err, _ := port.Open(batch, d, nil); err != nil || probe.observed.JobID != parent.JobID || probe.observed.Parallel != 3 {
		t.Fatalf("nested read: %v %+v", err, probe.observed)
	}
}
