package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/config"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	roster "github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/planfile"
)

// environmentPublication uses the same physical member and view key as the
// connector. Its private state distinguishes a successful historical archive
// read from a verified observation of the device after a policy write.
type environmentPublication struct {
	dns       *firemon.DeviceDNS
	profile   *bootstrap.Environment
	member    device.Device
	key       string
	lock      io.Closer
	review    evidence.Digest
	verifying bool
	prior     environmentRevision
}

type environmentRevision struct {
	DNS         evidence.Digest `json:"device_dns_digest,omitempty"`
	Review      evidence.Digest `json:"write_review,omitempty"`
	At          time.Time       `json:"observed_at"`
	Digest      evidence.Digest `json:"readback_digest,omitempty"` // empty while the result of a device write is unknown
	Persistence deploy.Phase    `json:"persistence,omitempty"`
}

func newEnvironmentPublication(profile *bootstrap.Environment, member device.Device) *environmentPublication {
	return &environmentPublication{profile: profile, member: member, key: store.DeviceKey(member, member.Labels["view"])}
}

func (o *options) publicationEnvironment(ctx context.Context, target device.Device, v firemon.Vendor, review deploy.Review) (*environmentPublication, error) {
	var source planfile.Source
	if doc, ok := review.(*planfile.Document); ok && doc != nil {
		source = doc.ObservationSource()
	}
	p, err := o.environmentForSource(ctx, target, v, source)
	if p != nil && review != nil {
		p.review = review.Digest()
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

func (p *environmentPublication) name() string { return p.profile.Name }

func (p *environmentPublication) path() string {
	return filepath.Join(p.profile.CacheDir, "firemon", "publications", p.key+".json")
}

func (p *environmentPublication) read(ctx context.Context) (environmentRevision, error) {
	var marker environmentRevision
	body, _, err := disk.ReadFile(ctx, p.path(), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return marker, nil
	}
	if err != nil {
		return marker, err
	}
	if err := json.Unmarshal(body, &marker); err != nil || !marker.valid() {
		return environmentRevision{}, fmt.Errorf("环境 %s 的成员 %s 更新记录损坏", p.name(), p.member.ID)
	}
	return marker, nil
}

func (m environmentRevision) valid() bool {
	if m.DNS != "" && (!m.DNS.Valid() || m.Digest == "") {
		return false
	}
	if m.At.IsZero() || m.Review != "" && !m.Review.Valid() {
		return false
	}
	if m.Digest == "" {
		return m.Persistence == ""
	}
	switch m.Persistence {
	case deploy.Skipped, deploy.Pending, deploy.Confirmed, deploy.Unconfirmed, deploy.Failed:
		return m.Digest.Valid()
	case deploy.Partial:
		return false // Partial is a command-write phase, never a save outcome.
	default:
		return false
	}
}

func (p *environmentPublication) write(ctx context.Context, marker environmentRevision) error {
	if !marker.valid() {
		return errors.New("设备变更的时间、配置摘要或持久化状态无效")
	}
	body, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	_, err = disk.WriteFile(ctx, p.path(), body)
	return err
}

func (p *environmentPublication) begin(ctx context.Context, at time.Time) error {
	if at.IsZero() {
		return errors.New("设备写入时间未知")
	}
	if err := p.acquire(ctx); err != nil {
		return err
	}
	prev, err := p.read(ctx)
	if err != nil {
		return err
	}
	if prev.At.After(at) {
		return errors.New("已有更新的设备变更记录，请核对设备配置与时间")
	}
	p.prior = prev
	review := p.review
	if p.verifying {
		review = prev.Review // Verification does not create a new physical write.
	}
	return p.write(ctx, environmentRevision{At: at.UTC(), Review: review})
}

func (p *environmentPublication) acquire(ctx context.Context) error {
	if err := disk.PrepareDir(filepath.Dir(p.path())); err != nil {
		return err
	}
	guard, err := disk.Lock(ctx, p.path()+".lock", 5*time.Second)
	if err != nil {
		return err
	}
	p.lock = guard
	return nil
}

func (p *environmentPublication) close() error {
	if p.lock == nil {
		return nil
	}
	err := p.lock.Close()
	p.lock = nil
	return err
}

func (p *environmentPublication) publish(ctx context.Context, raw string, observedAt time.Time, persistence deploy.Phase) error {
	prior, err := p.read(ctx)
	if err != nil {
		return err
	}
	if p.lock == nil || observedAt.Before(prior.At) {
		return errors.New("回读时间早于设备变更或更新未持锁，请重新采集")
	}
	root := filepath.Join(p.profile.CacheDir, "configurations")
	digest := evidence.DigestString(raw)
	if p.verifying && persistence == deploy.Confirmed && (p.prior.Review != p.review || (p.prior.Digest != "" && p.prior.Digest != digest)) {
		// A read of an older plan's expected bytes cannot settle another write's save.
		persistence = deploy.Unconfirmed
	}
	entry := config.Backup{Device: p.key, Text: raw, At: observedAt, Source: "post-change"}
	if _, err := archive.Import(ctx, root, entry, false); err != nil {
		return err
	}
	return p.confirm(ctx, environmentRevision{At: observedAt.UTC(), Digest: digest, Persistence: persistence, Review: prior.Review})
}

func (p *environmentPublication) confirm(ctx context.Context, marker environmentRevision) error {
	a, err := archive.OpenExisting(filepath.Join(p.profile.CacheDir, "configurations"))
	if err != nil {
		return err
	}
	head, err := a.Head(ctx, p.key)
	if err != nil {
		return err
	}
	if head.Version.Digest != marker.Digest || head.Checked.Before(marker.At) {
		return fmt.Errorf("环境缓存已有不同的更新观测：%w", p.pending())
	}
	if p.dns != nil {
		data, err := json.Marshal(p.dns)
		if err != nil {
			return err
		}
		if _, err := disk.WriteFile(ctx, p.path()+".dns", data); err != nil {
			return err
		}
		marker.DNS = evidence.DigestOf(data)
	}
	return p.write(ctx, marker)
}

func (p *environmentPublication) pending() error {
	return fmt.Errorf("环境 %s 成员 %s 变更后的配置尚待核实，请在操作结束后用 --live 重新采集：%w", p.name(), p.member.ID, filestore.ErrPending)
}

// beforeRead takes a pending device out of quarantine only through a fresh
// read that starts after the writer releases its lock. A successful historical
// attempt, a recent file import, or a still-running writer cannot do that.
func (p *environmentPublication) beforeRead(ctx context.Context, mode cache.Mode) error {
	m, err := p.read(ctx)
	if err != nil || m.At.IsZero() || m.Digest != "" {
		return err
	}
	if mode == cache.ModeOffline {
		return p.pending()
	}
	guard, err := disk.Lock(ctx, p.path()+".lock", time.Millisecond)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return p.pending()
		}
		return err
	}
	p.lock = guard
	return nil
}

func (p *environmentPublication) checkRead(ctx context.Context, obs archive.Observation, readErr error) (deploy.Phase, error) {
	// A live collect supplies independent running-state evidence, even on a
	// member with no prior change. Cached reads and imports cannot mint it.
	if readErr == nil && obs.RefreshError == nil && obs.Receipt != nil &&
		obs.Receipt.Source == cache.SourceCollected && obs.Receipt.Stored {
		lockedBeforeRead := p.lock != nil
		if !lockedBeforeRead {
			if err := p.acquire(ctx); err != nil {
				return "", err
			}
		}
		m, err := p.read(ctx)
		if err != nil {
			return "", err
		}
		pending := !m.At.IsZero() && m.Digest == ""
		if pending && (!lockedBeforeRead || !obs.RecordedAt.After(m.At)) || obs.RecordedAt.Before(m.At) ||
			obs.RecordedAt.Equal(m.At) && obs.Digest != m.Digest {
			return "", p.pending()
		}
		phase := deploy.Skipped
		if pending {
			phase = deploy.Unconfirmed
		} else if m.Digest == obs.Digest {
			phase = m.Persistence
		} else {
			m.Review = ""
		}
		return phase, p.confirm(ctx, environmentRevision{At: obs.RecordedAt.UTC(), Digest: obs.Digest, Persistence: phase, Review: m.Review})
	}
	m, err := p.read(ctx)
	if err != nil || m.At.IsZero() {
		return "", err
	}
	if m.Digest == "" {
		return "", p.pending()
	}
	if obs.RecordedAt.Before(m.At) || (obs.RecordedAt.Equal(m.At) && obs.Digest != m.Digest) {
		return "", p.pending()
	}
	if obs.Digest != m.Digest {
		return "", nil // The receipt applies only to the device configuration it verified.
	}
	return m.Persistence, nil
}
