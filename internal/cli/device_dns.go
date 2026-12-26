package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
)

type evidenceConfigurationReader interface {
	ReadWithEvidence(ctx context.Context, member device.Device, command string, interpret func(string, string) firemon.HARole, dns *netconnector.DNSCapture) (archive.Observation, firemon.HARole, time.Time, error)
}

func (o *options) validateDeviceDNS(cmd *cobra.Command) error {
	file := cmd.Flags().Changed("device-dns-file")
	switch {
	case file && strings.TrimSpace(o.deviceDNSFile) == "":
		return &usageError{errors.New("--device-dns-file 需要文件路径")}
	case (file || o.deviceDNS) && o.cloudInput():
		return &usageError{errors.New("设备 DNS 只适用于物理防火墙")}
	case file && o.deviceDNS:
		return &usageError{errors.New("--device-dns 与 --device-dns-file 不可同时使用")}
	case o.deviceDNS && (!o.read.Live || o.file != "" || o.snapshotID != ""):
		return &usageError{errors.New("--device-dns 需要 search --live，离线配置请使用 --device-dns-file")}
	}
	return nil
}

func importDeviceDNS(ctx context.Context, inv *inventory.Inventory, path string) (*inventory.Inventory, error) {
	data, _, err := disk.ReadFile(ctx, path, 16<<20)
	if err != nil {
		return nil, err
	}
	var input struct {
		Members []firemon.DeviceDNS `json:"members"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		return nil, fmt.Errorf("--device-dns-file: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("--device-dns-file 仅接受单个 JSON 对象")
	}
	return inv.WithDeviceDNS(input.Members)
}

// A failed optional probe cannot spoil a good configuration or supply a
// negative DNS answer. No raw session output is included in diagnostics.
func (o *options) attachDeviceDNS(loaded *workflow.Loaded, p bootstrap.Platform, c netconnector.DNSCapture, row *readEvidence) {
	ip, err := netip.ParseAddr(loaded.Host)
	switch {
	case p.DeviceDNS == nil || p.DeviceDNS.Parse == nil:
		row.DNSIssue = "unsupported"
	case c.Err != nil || c.Started.IsZero() || c.Received.Before(c.Started):
		row.DNSIssue = "unavailable"
	case err != nil || loaded.Firewall == nil:
		row.DNSIssue = "unbound"
	default:
		fw := loaded.Firewall
		records, e := p.DeviceDNS.Parse(c.Text, fw.VirtualSystem(), c.Started)
		if e != nil || len(records) == 0 {
			row.DNSIssue = "incomplete_or_missing_ttl"
			break
		}
		// TTL runs during transport. Only claim the interval from receipt
		// to the earliest possible expiration measured from command start.
		for i := range records {
			records[i].ObservedAt = c.Received
		}
		cache := firemon.DeviceDNS{ManagementIP: ip, VirtualSystem: fw.VirtualSystem(), Fingerprint: fw.Fingerprint(), Records: records}
		loaded.DeviceDNS, err = cache.Bind(ip, fw)
		if err != nil {
			row.DNSIssue = "expired_or_invalid"
			break
		}
		row.DeviceDNS = &cache
	}
	if row.DNSIssue != "" {
		fmt.Fprintf(o.deps.Stderr, "设备 %s 的 DNS 缓存不可用（%s），未采用设备解析。可用 --device-dns-file 导入含有效期的完整记录。\n", row.Device, row.DNSIssue)
	}
}

// The environment marker points to the cache captured with this precise
// configuration observation. A later read of identical bytes is a new event.
func (p *environmentPublication) restoreDeviceDNS(ctx context.Context, row *readEvidence, loaded *workflow.Loaded) error {
	marker, err := p.read(ctx)
	if err != nil || marker.DNS == "" || marker.Digest != row.Digest || !marker.At.Equal(row.RecordedAt) {
		return err
	}
	data, _, err := disk.ReadFile(ctx, p.path()+".dns", 16<<20)
	if err != nil {
		return fmt.Errorf("读取已存设备 DNS: %w", err)
	}
	var cache firemon.DeviceDNS
	if evidence.DigestOf(data) != marker.DNS || json.Unmarshal(data, &cache) != nil {
		return errors.New("设备 DNS 缓存完整性校验失败，请重新采集")
	}
	if loaded.Firewall.Fingerprint() != cache.Fingerprint || loaded.Firewall.VirtualSystem() != cache.VirtualSystem {
		row.DNSIssue = "different_policy_view"
		return nil
	}
	loaded.DeviceDNS, err = cache.Bind(p.member.Mgmt, loaded.Firewall)
	if err != nil {
		return fmt.Errorf("设备 DNS 证据与成员不匹配: %w", err)
	}
	row.DeviceDNS = &cache
	return nil
}
