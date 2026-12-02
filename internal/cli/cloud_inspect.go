package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"context"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/traffic"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func (o *options) cloudModel(cmd *cobra.Command) (workflow.Loaded, error) {
	var l workflow.Loaded
	if err := cloudFlags(cmd, "verbose", "dump"); err != nil {
		return l, err
	}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return l, err
	}
	if !s.Complete {
		return l, o.cloudPending(cmd, "策略表采集不完整")
	}
	cfg, err := o.cloudConfig(cmd.Context(), s)
	if err != nil {
		return l, err
	}
	l, err = workflow.FromConfig(cfg)
	l.Evidence.Source = "cloudfw"
	l.Evidence.CollectedAt = s.ObservedAt
	l.Evidence.File = o.cloudSnapshot
	return l, err
}

func (o *options) cloudConfig(ctx context.Context, s cloud.Snapshot) (*firemon.Config, error) {
	key, err := s.Fingerprint()
	if err != nil {
		return nil, err
	}
	return filestore.Parsed(ctx, o.toolDir, netconnector.PrivateFiles{}, firemon.VendorAliyunCloudFW, "UTC", nil, key, func(context.Context, string) (*firemon.Config, error) { return s.Config() })
}

func (o *options) cloudCollect(cmd *cobra.Command) error {
	if err := cloudFlags(cmd, "snapshot-out"); err != nil {
		return err
	}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	path := stringFlag(cmd, "snapshot-out")
	if path != "" {
		if err := writeCloudJSON(cmd.Context(), path, s); err != nil {
			return err
		}
	}
	if o.json {
		return writeJSON(cmd, s)
	}
	key, err := s.Fingerprint()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "已采集云策略表 %s　%d 条策略　%d 个地址簿　配置指纹 %s\n", s.Target.ID, len(s.Rules), len(s.Books), key)
	return err
}

func (o *options) cloudConverge(cmd *cobra.Command) error {
	l, err := o.cloudModel(cmd)
	if err != nil {
		return err
	}
	r, err := converge.AnalyzeContext(cmd.Context(), l.Firewall, converge.Options{Now: o.deps.Now})
	if err != nil {
		return err
	}
	if o.json {
		return writeJSON(cmd, r)
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("策略表 %s　%d 项配置审查发现\n", l.Config.Hostname, len(r.Findings))
	v, _ := cmd.Flags().GetCount("verbose")
	if v > 0 {
		printConverge(p, r)
	} else {
		printReviewSummary(p, r)
	}
	return p.err
}

func (o *options) cloudHits(cmd *cobra.Command) error {
	if err := cloudFlags(cmd, "verbose"); err != nil {
		return err
	}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	if !s.Complete {
		return o.cloudPending(cmd, "云策略表采集不完整")
	}
	type counter struct {
		UUID    string `json:"uuid"`
		Hits    *int64 `json:"hits"`
		LastHit int64  `json:"last_hit,omitempty"`
	}
	rows := make([]counter, 0, len(s.Rules))
	for _, r := range s.Rules {
		var raw struct {
			Hits *int64 `json:"HitTimes"`
		}
		_ = json.Unmarshal(r.Raw, &raw)
		if r.HitTimes != 0 {
			raw.Hits = &r.HitTimes
		}
		rows = append(rows, counter{r.UUID, raw.Hits, r.HitLastTime})
	}
	if o.json {
		return writeJSON(cmd, struct {
			Target cloud.Target `json:"target"`
			Rules  []counter    `json:"rules"`
		}{s.Target, rows})
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("策略表 %s　观测时间 %s\n", s.Target.ID, s.ObservedAt)
	for _, r := range rows {
		if r.Hits == nil {
			p.f("  %s　云端未返回命中计数\n", r.UUID)
			continue
		}
		p.f("  %s　命中 %d", r.UUID, *r.Hits)
		if v, _ := cmd.Flags().GetBool("verbose"); v && r.LastHit > 0 {
			p.f("　最后命中 %s", time.Unix(r.LastHit, 0).UTC().Format(time.RFC3339))
		}
		p.f("\n")
	}
	return p.err
}

func (o *options) cloudNAT(cmd *cobra.Command, addr traffic.AddressSet) error {
	if err := cloudFlags(cmd, "ip", "service", "src", "dst", "verbose"); err != nil {
		return err
	}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	if s.Target.Boundary != "nat" {
		return &usageError{errors.New("网关地址转换查询需要选择 NAT 边界及其网关")}
	}
	if !s.Complete {
		return o.cloudPending(cmd, "NAT 网关采集不完整")
	}
	var matches []cloud.NATMapping
	var incomplete []string
	for _, m := range s.NATMappings {
		match, complete := cloudMappingMatches(m, addr, stringFlag(cmd, "src"), stringFlag(cmd, "dst"), stringFlag(cmd, "service"))
		if !complete {
			incomplete = append(incomplete, m.ID)
		} else if match {
			matches = append(matches, m)
		}
	}
	if o.json {
		err = writeJSON(cmd, struct {
			Target     cloud.Target       `json:"target"`
			Mappings   []cloud.NATMapping `json:"mappings"`
			Incomplete []string           `json:"incomplete,omitempty"`
		}{s.Target, matches, incomplete})
	} else {
		p := &printer{w: cmd.OutOrStdout()}
		p.f("NAT 网关 %s　地址 %s　匹配 %d 项转换\n", s.Target.ResourceID, addr.String(), len(matches))
		for _, m := range matches {
			if strings.EqualFold(m.Kind, "snat") {
				p.f("  SNAT %s　源 %s → %s　状态 %s\n", m.ID, m.Source, m.ExternalIP, m.Status)
			} else {
				p.f("  DNAT %s　%s:%s → %s:%s　%s　状态 %s\n", m.ID, m.ExternalIP, m.ExternalPort, m.InternalIP, m.InternalPort, m.Protocol, m.Status)
			}
		}
		if len(incomplete) > 0 {
			p.f("映射需核实　%s\n", strings.Join(incomplete, "、"))
		}
		err = p.err
	}
	if err == nil && len(incomplete) > 0 {
		return errUndecided
	}
	return err
}

func cloudMappingMatches(m cloud.NATMapping, addr traffic.AddressSet, src, dst, service string) (bool, bool) {
	internal := m.InternalIP
	snat := strings.EqualFold(m.Kind, "snat")
	if snat {
		internal = m.Source
	} else if !strings.EqualFold(m.Kind, "dnat") {
		return false, false
	}
	local, err := traffic.ParseAddressSet(internal)
	public, err2 := traffic.ParseAddressSet(m.ExternalIP)
	if err != nil || err2 != nil {
		return false, false
	}
	if !addr.Overlaps(local) && !addr.Overlaps(public) {
		return false, true
	}
	limit, side := dst, public
	if snat {
		limit, side = src, local
	}
	if limit != "" {
		a, err := traffic.ParseAddressSet(limit)
		if err != nil {
			return false, false
		}
		if !a.Overlaps(side) {
			return false, true
		}
	}
	if !snat && service != "" && !strings.EqualFold(m.Protocol, "any") {
		req, err := traffic.ParseServiceSet(service)
		if err != nil {
			return false, false
		}
		outer, knownOuter := mappingService(addr, public, req, m.Protocol, m.ExternalPort)
		inner, knownInner := mappingService(addr, local, req, m.Protocol, m.InternalPort)
		return outer || inner, knownOuter && knownInner
	}
	return true, true
}

func mappingService(addr, side traffic.AddressSet, req traffic.ServiceSet, proto, port string) (bool, bool) {
	if !side.Overlaps(addr) {
		return false, true
	}
	if port == "-1" || strings.EqualFold(port, "any") {
		port = "0-65535"
	}
	if port == "" || (!strings.EqualFold(proto, "tcp") && !strings.EqualFold(proto, "udp")) {
		return false, false
	}
	actual, err := traffic.ParseServiceSet(strings.ToLower(proto) + "/" + port)
	return err == nil && actual.Overlaps(req), err == nil
}

func (o *options) inspectionModel(cmd *cobra.Command) (workflow.Loaded, error) {
	if o.cloudInput() {
		return o.cloudModel(cmd)
	}
	l, _, err := o.load(cmd.Context())
	return l, err
}

func (o *options) cloudPending(cmd *cobra.Command, reason string) error {
	var err error
	if o.json {
		err = writeJSON(cmd, map[string]string{"status": "pending", "reason": reason})
	} else {
		_, err = fmt.Fprintln(cmd.OutOrStdout(), "需核实　"+reason)
	}
	if err != nil {
		return err
	}
	return errUndecided
}
