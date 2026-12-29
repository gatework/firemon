package workflow

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
)

// EnvironmentPublication uses the same physical member and view key as the
// connector. Its private state distinguishes a successful historical archive
// read from a verified observation of the device after a policy write.
type EnvironmentPublication struct {
	DNS       *firemon.DeviceDNS
	profile   *bootstrap.Environment
	member    device.Device
	key       string
	lock      io.Closer
	Review    evidence.Digest
	Verifying bool
	prior     EnvironmentRevision
}

// EnvironmentRevision is the last observed readback or an unresolved write.
type EnvironmentRevision struct {
	DNS         evidence.Digest `json:"device_dns_digest,omitempty"`
	Review      evidence.Digest `json:"write_review,omitempty"`
	At          time.Time       `json:"observed_at"`
	Digest      evidence.Digest `json:"readback_digest,omitempty"` // empty while the result of a device write is unknown
	Persistence deploy.Phase    `json:"persistence,omitempty"`
}

// NewEnvironmentPublication binds a publication to one physical member and view.
func NewEnvironmentPublication(profile *bootstrap.Environment, member device.Device) *EnvironmentPublication {
	return &EnvironmentPublication{profile: profile, member: member, key: store.DeviceKey(member, member.Labels["view"])}
}

// Name identifies the bound environment.
func (p *EnvironmentPublication) Name() string { return p.profile.Name }

// Path locates the publication marker.
func (p *EnvironmentPublication) Path() string {
	if paths, err := p.profile.Paths.Module("firemon"); err == nil {
		return filepath.Join(paths.Changes(), "publications", p.key+".json")
	}
	return filepath.Join(p.profile.CacheDir, "firemon", "publications", p.key+".json")
}

// Read returns the current publication marker.
func (p *EnvironmentPublication) Read(ctx context.Context) (EnvironmentRevision, error) {
	var marker EnvironmentRevision
	body, _, err := disk.ReadFile(ctx, p.Path(), 4096)
	if errors.Is(err, os.ErrNotExist) {
		return marker, nil
	}
	if err != nil {
		return marker, err
	}
	if err := json.Unmarshal(body, &marker); err != nil || !marker.valid() {
		return EnvironmentRevision{}, fmt.Errorf("环境 %s 的成员 %s 更新记录损坏", p.Name(), p.member.ID)
	}
	return marker, nil
}

func (m EnvironmentRevision) valid() bool {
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

// Begin marks a pending device write while holding its lock.
func (p *EnvironmentPublication) Begin(ctx context.Context, at time.Time) error {
	if at.IsZero() {
		return errors.New("设备写入时间未知")
	}
	if err := p.acquire(ctx); err != nil {
		return err
	}
	prev, err := p.Read(ctx)
	if err != nil {
		return err
	}
	if prev.At.After(at) {
		return errors.New("已有更新的设备变更记录，请核对设备配置与时间")
	}
	p.prior = prev
	review := p.Review
	if p.Verifying {
		review = prev.Review // Verification does not create a new physical write.
	}
	return p.write(ctx, EnvironmentRevision{At: at.UTC(), Review: review})
}

// Close releases the publication lock.
func (p *EnvironmentPublication) Close() error {
	if p.lock == nil {
		return nil
	}
	err := p.lock.Close()
	p.lock = nil
	return err
}

// Publish records a post-change observation and its persistence.
func (p *EnvironmentPublication) Publish(ctx context.Context, readback archive.ReadResult, persistence deploy.Phase) error {
	raw, observedAt := readback.Text, readback.ObservedAt
	prior, err := p.Read(ctx)
	if err != nil {
		return err
	}
	if p.lock == nil || observedAt.Before(prior.At) {
		return errors.New("回读时间早于设备变更或更新未持锁，请重新采集")
	}
	root := p.profile.Storage().Configurations
	digest := evidence.DigestString(raw)
	if p.Verifying && persistence == deploy.Confirmed && (p.prior.Review != p.Review || (p.prior.Digest != "" && p.prior.Digest != digest)) {
		// A read of an older plan's expected bytes cannot settle another write's save.
		persistence = deploy.Unconfirmed
	}
	// This is a live readback, not a file import. Only a verified session
	// may advance an already identity-bound configuration head.
	a, err := archive.Open(root)
	if err != nil {
		return err
	}
	_, err = a.ObserveVerified(ctx, p.member, p.member.Labels["view"], cache.ModeLive, cmp.Or(p.profile.ConfigTTL, bootstrap.DefaultConfigTTL),
		func(context.Context) (archive.ReadResult, error) { return readback, nil })
	if err != nil {
		return err
	}
	return p.confirm(ctx, EnvironmentRevision{At: observedAt.UTC(), Digest: digest, Persistence: persistence, Review: prior.Review})
}

// Pending reports an unconfirmed configuration.
func (p *EnvironmentPublication) Pending() error {
	return fmt.Errorf("环境 %s 成员 %s 变更后的配置尚待核实，请在操作结束后用 --live 重新采集：%w", p.Name(), p.member.ID, filestore.ErrPending)
}

// BeforeRead takes a pending device out of quarantine only through a fresh
// read that starts after the writer releases its lock. A successful historical
// attempt, a recent file import, or a still-running writer cannot do that.
func (p *EnvironmentPublication) BeforeRead(ctx context.Context, mode cache.Mode) error {
	m, err := p.Read(ctx)
	if err != nil || m.At.IsZero() || m.Digest != "" {
		return err
	}
	if mode == cache.ModeOffline {
		return p.Pending()
	}
	guard, err := disk.Lock(ctx, p.Path()+".lock", time.Millisecond)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return p.Pending()
		}
		return err
	}
	p.lock = guard
	return nil
}

// CheckRead checks a read against the last known write.
func (p *EnvironmentPublication) CheckRead(ctx context.Context, obs archive.Observation, readErr error) (deploy.Phase, error) {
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
		m, err := p.Read(ctx)
		if err != nil {
			return "", err
		}
		pending := !m.At.IsZero() && m.Digest == ""
		if pending && (!lockedBeforeRead || !obs.RecordedAt.After(m.At)) || obs.RecordedAt.Before(m.At) ||
			obs.RecordedAt.Equal(m.At) && obs.Digest != m.Digest {
			return "", p.Pending()
		}
		phase := deploy.Skipped
		if pending {
			phase = deploy.Unconfirmed
		} else if m.Digest == obs.Digest {
			phase = m.Persistence
		} else {
			m.Review = ""
		}
		return phase, p.confirm(ctx, EnvironmentRevision{At: obs.RecordedAt.UTC(), Digest: obs.Digest, Persistence: phase, Review: m.Review})
	}
	m, err := p.Read(ctx)
	if err != nil || m.At.IsZero() {
		return "", err
	}
	if m.Digest == "" {
		return "", p.Pending()
	}
	if obs.RecordedAt.Before(m.At) || (obs.RecordedAt.Equal(m.At) && obs.Digest != m.Digest) {
		return "", p.Pending()
	}
	if obs.Digest != m.Digest {
		return "", nil // The receipt applies only to the device configuration it verified.
	}
	return m.Persistence, nil
}

// Key is the archive identity including the logical view.
func (p *EnvironmentPublication) Key() string { return p.key }

// Member is the target selected at publication time.
func (p *EnvironmentPublication) Member() device.Device { return p.member }

// ConfigurationsDir returns the bound environment's archive root.
func (p *EnvironmentPublication) ConfigurationsDir() string {
	return p.profile.Storage().Configurations
}

func (p *EnvironmentPublication) write(ctx context.Context, marker EnvironmentRevision) error {
	if !marker.valid() {
		return errors.New("设备变更的时间、配置摘要或持久化状态无效")
	}
	body, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	_, err = disk.WriteFile(ctx, p.Path(), body)
	return err
}

func (p *EnvironmentPublication) acquire(ctx context.Context) error {
	if err := disk.PrepareDir(filepath.Dir(p.Path())); err != nil {
		return err
	}
	guard, err := disk.Lock(ctx, p.Path()+".lock", 5*time.Second)
	if err != nil {
		return err
	}
	p.lock = guard
	return nil
}

func (p *EnvironmentPublication) confirm(ctx context.Context, marker EnvironmentRevision) error {
	a, err := archive.OpenExisting(p.profile.Storage().Configurations)
	if err != nil {
		return err
	}
	head, err := a.Head(ctx, p.key)
	if err != nil {
		return err
	}
	if head.Version.Digest != marker.Digest || head.Checked.Before(marker.At) {
		return fmt.Errorf("环境缓存已有不同的更新观测：%w", p.Pending())
	}
	if p.DNS != nil {
		data, err := json.Marshal(p.DNS)
		if err != nil {
			return err
		}
		if _, err := disk.WriteFile(ctx, p.Path()+".dns", data); err != nil {
			return err
		}
		marker.DNS = evidence.DigestOf(data)
	}
	return p.write(ctx, marker)
}
