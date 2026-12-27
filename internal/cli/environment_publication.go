package cli

import (
	"context"
	"fmt"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	roster "github.com/gatework/netops/v2/inventory"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
)

// environmentPublication attaches CLI evidence formatting to the publication.
type environmentPublication struct {
	*workflow.EnvironmentPublication
}

func newEnvironmentPublication(profile *bootstrap.Environment, member device.Device) *environmentPublication {
	return &environmentPublication{workflow.NewEnvironmentPublication(profile, member)}
}

func (o *options) publicationEnvironment(ctx context.Context, target device.Device, v firemon.Vendor, review deploy.Review) (*environmentPublication, error) {
	var source planfile.Source
	if doc, ok := review.(*planfile.Document); ok && doc != nil {
		source = doc.ObservationSource()
	}
	p, err := o.environmentForSource(ctx, target, v, source)
	if p != nil && review != nil {
		p.Review = review.Digest()
	}
	return p, err
}

func (o *options) environmentForSource(ctx context.Context, target device.Device, v firemon.Vendor, source planfile.Source) (*environmentPublication, error) {
	name := o.read.Environment
	if source.Environment != "" {
		if name != "" && name != source.Environment {
			return nil, &usageError{fmt.Errorf("方案来自环境 %s，与 --environment %s 不一致", source.Environment, name)}
		}
		name = source.Environment
	}
	if name == "" {
		return nil, nil //nolint:nilnil // Standalone devices have no associated environment.
	}
	profile, err := o.deps.layout().ReadEnvironment(ctx, name, "")
	if err != nil {
		return nil, &usageError{err}
	}
	inv, err := roster.ReadFile(ctx, profile.Inventory)
	if err != nil {
		return nil, &usageError{err}
	}
	member, ok := inv.ByAddr(target.Mgmt.Unmap())
	if !ok || !(netconnector.FirewallFilter{Vendor: v, Host: target.Mgmt}).Match(member) {
		return nil, &usageError{fmt.Errorf("环境 %s 中没有与目标 %s（%s）一致的设备", name, target.Mgmt, v)}
	}
	if source.Environment != "" && (source.Member != member.ID || source.View != member.Labels["view"]) {
		return nil, &usageError{fmt.Errorf("环境 %s 中目标 %s 的成员标识或视图与已审阅方案不一致", name, target.Mgmt)}
	}
	return newEnvironmentPublication(profile, member), nil
}
