package aliyun

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func strictMode(raw string) string {
	switch raw {
	case "on", "1":
		return "strict"
	case "off", "0":
		return "loose"
	default:
		return "unknown"
	}
}

func (c *Client) protection(ctx context.Context, s *vendor.Snapshot) error {
	switch s.Target.Boundary {
	case "internet":
		return c.internet(ctx, s)
	case "vpc":
		return c.vpcCoverage(ctx, s)
	default:
		return c.natCoverage(ctx, s)
	}
}

func (c *Client) internet(ctx context.Context, s *vendor.Snapshot) error {
	cfg, err := c.read(ctx, "DescribePolicyAdvancedConfig", fields{})
	if err != nil {
		return err
	}
	s.EngineMode = strictMode(value(cfg, "InternetSwitch"))
	s.StrictEIPs = stringsAt(cfg, "Eips")
	list := pageList{"DescribeAssetList", "Assets", "InternetAddress", false}
	uid, err := strconv.ParseInt(s.Target.AccountID, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid asset member UID: %w", err)
	}
	rows, err := list.all(ctx, c.read, fields{"RegionNo": s.Target.Region, "IpVersion": s.Target.IPVersion, "MemberUid": uid})
	if err != nil {
		return err
	}
	for _, r := range rows {
		if owner := cmp.Or(value(r, "MemberUid"), value(r, "AliUid")); owner != "" && owner != s.Target.AccountID {
			continue
		}
		if value(r, "RegionID") != s.Target.Region || value(r, "IpVersion") != s.Target.IPVersion {
			continue
		}
		status := value(r, "ProtectStatus")
		s.Protection = append(s.Protection, vendor.Protection{ResourceID: value(r, "ResourceInstanceId"), Address: value(r, "InternetAddress"), Region: s.Target.Region, Status: status})
		if status == "open" {
			s.Protected = true
		}
	}
	return nil
}

func (c *Client) vpcCoverage(ctx context.Context, s *vendor.Snapshot) error {
	t := s.Target
	list := pageList{"DescribeVpcFirewallAclGroupList", "AclGroupList", "AclGroupId", false}
	rows, err := list.all(ctx, c.read, fields{})
	if err != nil {
		return err
	}
	idx := slices.IndexFunc(rows, func(f fields) bool { return value(f, "AclGroupId") == t.ResourceID })
	if idx < 0 {
		return errors.New("VPC ACL group absent from current account")
	}
	if uid := value(rows[idx], "MemberUid"); uid != "" && uid != t.AccountID {
		return errors.New("VPC ACL group belongs to another member")
	}
	conf, _ := rows[idx]["AclConfig"].(map[string]any)
	s.EngineMode = strictMode(value(conf, "StrictMode"))
	firewalls, err := c.vpcFirewalls(ctx, t)
	if err != nil {
		return err
	}
	var parent string
	if strings.HasPrefix(t.ResourceID, "cen-") {
		parent = t.ResourceID
	}
	s.Protected = len(firewalls) > 0
	for _, fw := range firewalls {
		id, status := value(fw, "VpcFirewallId"), value(fw, "FirewallSwitchStatus")
		s.Protection = append(s.Protection, vendor.Protection{ParentID: parent, ResourceID: id, Region: t.Region, Status: status})
		for _, cidr := range stringsAt(fw, "LocalVpc.DefendCidrList") {
			s.Protection = append(s.Protection, vendor.Protection{ParentID: parent, ResourceID: id, Region: t.Region, Status: status, Address: cidr})
		}
		if value(fw, "FirewallId") != "" {
			ok, e := c.trDiversion(ctx, id, s)
			if e != nil {
				return e
			}
			if !ok {
				s.Protected = false
			}
		}
		if status != "opened" {
			s.Protected = false
		}
	}
	return nil
}

func (c *Client) vpcFirewalls(ctx context.Context, t vendor.Target) ([]fields, error) {
	// A CEN policy package is keyed by the CEN ID; Express Connect uses the firewall ID.
	if strings.HasPrefix(t.ResourceID, "vfw-tr-") {
		return c.transitFirewalls(ctx, t, fields{"RegionNo": t.Region, "FirewallId": t.ResourceID})
	}
	p := pageList{"DescribeVpcFirewallList", "VpcFirewalls", "VpcFirewallId", false}
	args := fields{"RegionNo": t.Region, "VpcFirewallId": t.ResourceID}
	if strings.HasPrefix(t.ResourceID, "cen-") {
		p.action = "DescribeVpcFirewallCenList"
		delete(args, "VpcFirewallId")
		args["CenId"] = t.ResourceID
	}
	rows, err := p.all(ctx, c.read, args)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if p.action == "DescribeVpcFirewallCenList" && value(r, "CenId") != t.ResourceID {
			return nil, errors.New("VPC firewall outside requested CEN")
		}
		if p.action == "DescribeVpcFirewallList" && value(r, "VpcFirewallId") != t.ResourceID {
			return nil, errors.New("VPC firewall outside requested ACL group")
		}
		if uid := value(r, "MemberUid"); uid != "" && uid != t.AccountID {
			return nil, errors.New("VPC firewall outside requested account")
		}
	}
	if strings.HasPrefix(t.ResourceID, "cen-") {
		modern, e := c.transitFirewalls(ctx, t, fields{"RegionNo": t.Region, "CenId": t.ResourceID})
		if e != nil {
			return nil, e
		}
		for _, fw := range modern {
			if slices.ContainsFunc(rows, func(r fields) bool { return value(r, "VpcFirewallId") == value(fw, "VpcFirewallId") }) {
				return nil, errors.New("ambiguous CEN firewall identity")
			}
		}
		rows = append(rows, modern...)
	}
	return rows, nil
}

func (c *Client) transitFirewalls(ctx context.Context, t vendor.Target, args fields) ([]fields, error) {
	p := pageList{"DescribeTrFirewallsV2List", "VpcTrFirewalls", "FirewallId", true}
	rows, err := p.all(ctx, c.read, args)
	if err != nil {
		return nil, err
	}
	identity := "FirewallId"
	if strings.HasPrefix(t.ResourceID, "cen-") {
		identity = "CenId"
	}
	for _, r := range rows {
		if value(r, "RegionNo") != t.Region || value(r, identity) != t.ResourceID {
			return nil, errors.New("transit router outside target scope")
		}
		if uid := value(r, "OwnerId"); uid != "" && uid != t.AccountID {
			return nil, errors.New("transit router owner differs from target account")
		}
		r["VpcFirewallId"] = r["FirewallId"]
	}
	return rows, nil
}

func (c *Client) trDiversion(ctx context.Context, id string, s *vendor.Snapshot) (bool, error) {
	list := pageList{"DescribeTrFirewallV2RoutePolicyList", "TrFirewallRoutePolicies", "TrFirewallRoutePolicyId", true}
	rows, err := list.all(ctx, c.read, fields{"FirewallId": id})
	if err != nil {
		return false, err
	}
	enabled := false
	for _, r := range rows {
		// The provider returns policy IDs only. Bind them to the FirewallId
		// in this request, already checked against the selected group.
		status := value(r, "PolicyStatus")
		s.Protection = append(s.Protection, vendor.Protection{ParentID: id, ResourceID: value(r, "TrFirewallRoutePolicyId"), Status: status, Region: s.Target.Region})
		if status == "opened" {
			enabled = true
		}
	}
	return enabled, nil
}

func (c *Client) natCoverage(ctx context.Context, s *vendor.Snapshot) error {
	t := s.Target
	reply, err := c.read(ctx, "DescribeNatFirewallAclGroupList", fields{})
	if err != nil {
		return err
	}
	groups, err := items(reply, "NatFirewalls")
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(groups, func(f fields) bool {
		return value(f, "NatGatewayId") == t.ResourceID && value(f, "RegionNo") == t.Region
	}) {
		return errors.New("NAT gateway has no policy group in requested region")
	}
	list := pageList{"DescribeNatFirewallList", "NatFirewallList", "ProxyId", true}
	rows, err := list.all(ctx, c.read, fields{"RegionNo": t.Region, "NatGatewayId": t.ResourceID})
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return fmt.Errorf("expected one firewall on NAT gateway, found %d", len(rows))
	}
	r := rows[0]
	if value(r, "RegionId") != t.Region || value(r, "NatGatewayId") != t.ResourceID {
		return errors.New("NAT firewall outside requested scope")
	}
	if uid := cmp.Or(value(r, "MemberUid"), value(r, "AliUid")); uid != "" && uid != t.AccountID {
		return errors.New("NAT firewall outside requested account")
	}
	s.EngineMode = strictMode(value(r, "StrictMode"))
	s.Protected = value(r, "ProxyStatus") == "normal"
	s.Protection = []vendor.Protection{{ParentID: t.ResourceID, ResourceID: value(r, "ProxyId"), Region: t.Region, Status: value(r, "ProxyStatus")}}
	s.NATMappings, err = c.mappings(ctx, t)
	if err != nil {
		return err
	}
	for _, m := range s.NATMappings {
		if m.Kind == "snat" && m.Source != "" && strings.EqualFold(m.Status, "Available") {
			s.Protection = append(s.Protection, vendor.Protection{ParentID: t.ResourceID, ResourceID: value(r, "ProxyId"), Region: t.Region, Status: value(r, "ProxyStatus"), Address: m.Source})
		}
	}
	return nil
}
