package cli

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/archive"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/catalog"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/planfile"
)

type changePublication struct {
	*deploy.Publication
	environment *environmentPublication
	readback    archive.ReadResult
}

// bind keeps the witness with the session that actually supplied these bytes.
// The management address alone cannot authorize a verified publication.
func (p *changePublication) bind(open deploy.Opener) deploy.Opener {
	if p.environment == nil {
		return open
	}
	return func(ctx context.Context, run func(context.Context, deploy.Session) error) (error, error) {
		return open(ctx, func(ctx context.Context, s deploy.Session) error {
			member, target := p.environment.Member(), s.Device()
			reporter, ok := s.(ops.IdentityReporter)
			if !ok || reporter.Identity() != cache.IdentityMatched || member.Mgmt.Unmap() != target.Mgmt.Unmap() ||
				member.ID != target.ID || member.Platform != target.Platform || !strings.EqualFold(member.Name, target.Name) {
				return errors.New("设备会话身份与已审阅的环境成员不符")
			}
			err := run(ctx, s)
			_, raw, at := s.Readback()
			p.readback = archive.ReadResult{Text: raw, ObservedAt: at, Identity: reporter.Identity(), CollectionID: rand.Text()}
			return err
		})
	}
}

func (p *changePublication) publishReadback(ctx context.Context, _ *firemon.Firewall, raw string, at time.Time, persistence deploy.Phase) error {
	if p.readback.Text != raw || !p.readback.ObservedAt.Equal(at) {
		return errors.New("归档内容与本次设备回读不符")
	}
	return p.environment.Publish(ctx, p.readback, persistence)
}

// preparePublication resolves local destinations before the device can be
// modified. The device lease and the observation lock cover all physical writes.
func (o *options) preparePublication(ctx context.Context, storeRoot string, platform bootstrap.Platform, review deploy.Review, verifying bool) (*changePublication, func() error, error) {
	target, err := netconnector.Target(platform.Vendor, o.device.host)
	if err != nil {
		return nil, nil, err
	}
	store, err := bootstrap.OpenSnapshots(storeRoot)
	if err != nil {
		return nil, nil, err
	}
	snaps, err := store.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	var name string
	if doc, ok := review.(*planfile.Document); ok && doc != nil {
		name = doc.ObservationSource().Snapshot
	}
	env, err := o.publicationEnvironment(ctx, target, platform.Vendor, review)
	if err != nil {
		return nil, nil, err
	}
	if env != nil {
		env.Verifying = verifying
		// The same management IP may be reused in independent environments or views.
		name = "env-" + string(evidence.DigestString(env.Name()+"\x00"+env.Key()))
	}
	name, prior, err := o.publicationMember(ctx, name, target, platform.Vendor, snaps)
	if err != nil {
		return nil, nil, &usageError{err}
	}
	s := &snapshotPublication{
		store: store, prior: prior, environment: env,
		member: filestore.Snapshot{Device: name, Vendor: platform.Vendor, Host: target.Mgmt.String(), ServiceBook: platform.Services},
	}
	pub := &changePublication{Publication: &deploy.Publication{Name: name, Begin: s.begin, Snapshot: s.publish, Index: s.checkIndex}, environment: env}
	if review != nil {
		s.member.WriteReview = string(review.Digest())
	}
	if env != nil {
		s.member.Environment, s.member.Member, s.member.View = env.Name(), env.Member().ID, env.Member().Labels["view"]
		pub.Environment = env.Name()
		pub.Archive = pub.publishReadback
	}
	return pub, s.close, nil
}

type snapshotPublication struct {
	store       *filestore.Store
	prior       *filestore.Snapshot
	member      filestore.Snapshot
	environment *environmentPublication
	lock        io.Closer
}

func (s *snapshotPublication) begin(ctx context.Context, fw *firemon.Firewall, raw string, observedAt, at time.Time) error {
	var err error
	s.lock, err = s.store.LockObservation(ctx, s.member.Device)
	if err != nil {
		return err
	}
	var marked filestore.Snapshot
	var prevPending time.Time
	if s.prior != nil {
		prevPending = s.prior.PendingSince
		marked, err = s.store.MarkPending(ctx, *s.prior, s.member.Host, at)
	} else {
		initial := s.member
		initial.Raw, initial.Firewall = raw, fw
		initial.CollectedAt, initial.PendingSince = observedAt, at
		marked, err = s.store.Refresh(ctx, initial, nil)
	}
	if err != nil {
		return fmt.Errorf("准备快照 %s：%w", s.member.Device, err)
	}
	s.prior = &marked
	if s.environment == nil {
		return nil
	}
	if err := s.environment.Begin(ctx, at); err != nil {
		// No write can have reached the device while Begin is failing.
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_, restoreErr := s.store.MarkPending(restoreCtx, marked, s.member.Host, prevPending)
		return errors.Join(err, restoreErr)
	}
	return nil
}

func (s *snapshotPublication) publish(ctx context.Context, fw *firemon.Firewall, raw string, at time.Time, persistence deploy.Phase) error {
	if fw == nil || fw.Vendor() != s.member.Vendor || raw == "" || at.IsZero() {
		return errors.New("设备未返回可验证的运行配置或观测时间")
	}
	current := s.member
	current.Firewall, current.Raw, current.CollectedAt = fw, raw, at
	current.Persistence = string(persistence)
	_, err := s.store.Refresh(ctx, current, s.prior)
	return err
}

func (s *snapshotPublication) checkIndex(ctx context.Context, fw *firemon.Firewall, raw string, _ time.Time, _ deploy.Phase) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := catalog.NewWithCompiled(nil, catalog.CompiledConfiguration{
		DeviceID: cmp.Or(s.member.Member, s.member.Host), View: s.member.View, ObservationID: string(evidence.DigestString(raw)), Firewall: fw,
	})
	return errors.Join(err, ctx.Err())
}

func (s *snapshotPublication) close() error {
	var err error
	if s.environment != nil {
		err = s.environment.Close()
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return err
}

// publicationMember resolves the name, then checks it against both the saved
// identity and the inventory. A display name alone cannot bind a device.
func (o *options) publicationMember(ctx context.Context, requested string, target device.Device, vendor firemon.Vendor, snaps []filestore.Snapshot) (string, *filestore.Snapshot, error) {
	host := target.Mgmt.String()
	roster, err := o.topologyEntries(ctx)
	if err != nil {
		return "", nil, err
	}
	names := inventorySnapshotNames(roster, host)
	if requested == "" && len(names) == 0 {
		for _, s := range snaps {
			if _, err := filestore.BindHost(s.Host, host); err == nil && s.Host != "" && s.Vendor == vendor {
				names = append(names, s.Device)
			}
		}
	}
	if requested == "" {
		switch len(names) {
		case 0:
			requested = target.ID
		case 1:
			requested = names[0]
		default:
			return "", nil, fmt.Errorf("设备 %s 关联多个快照 %q，请在设备拓扑清单中明确登记物理成员", host, names)
		}
	}
	return publicationBinding(requested, host, vendor, roster, snaps)
}

func inventorySnapshotNames(roster []yamlfile.Firewall, host string) []string {
	var names []string
	for _, entry := range roster {
		registered := cmp.Or(entry.Host, backupAddress(entry.Name+".txt"))
		if _, err := filestore.BindHost(registered, host); registered != "" && err == nil && !slices.Contains(names, entry.Name) {
			names = append(names, entry.Name)
		}
	}
	return names
}

func publicationBinding(name, host string, vendor firemon.Vendor, roster []yamlfile.Firewall, snaps []filestore.Snapshot) (string, *filestore.Snapshot, error) {
	if err := filestore.ValidateName(name); err != nil {
		return "", nil, fmt.Errorf("无效的发布快照名 %q：%w", name, err)
	}
	for _, entry := range roster {
		if entry.Name != name {
			continue
		}
		registered := cmp.Or(entry.Host, backupAddress(entry.Name+".txt"))
		if _, err := filestore.BindHost(registered, host); err != nil {
			return "", nil, fmt.Errorf("清单中的快照 %s 已绑定其他设备 %s", name, registered)
		}
	}
	for i := range snaps {
		s := &snaps[i]
		if s.Device != name {
			continue
		}
		if _, err := filestore.BindHost(s.Host, host); err != nil || s.Vendor != vendor {
			return "", nil, fmt.Errorf("快照 %s 属于另一台设备", name)
		}
		return name, s, nil
	}
	return name, nil, nil
}
