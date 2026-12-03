package aliyun

import (
	"context"
	"errors"
	"fmt"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// Read the table IDs from the regional VPC gateway. NAT ACLs contain no address translations.
func (c *Client) mappings(ctx context.Context, t vendor.Target) ([]vendor.NATMapping, error) {
	gwList := pageList{"DescribeNatGateways", "NatGateways.NatGateway", "NatGatewayId", true}
	rows, err := gwList.all(ctx, c.gateway, fields{"RegionId": t.Region, "NatGatewayId": t.ResourceID})
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || value(rows[0], "NatGatewayId") != t.ResourceID {
		return nil, errors.New("regional VPC gateway does not match NAT firewall")
	}
	var out []vendor.NATMapping
	tables := []struct {
		path, key string
		list      pageList
	}{
		{"ForwardTableIds.ForwardTableId", "ForwardTableId", pageList{"DescribeForwardTableEntries", "ForwardTableEntries.ForwardTableEntry", "ForwardEntryId", true}},
		{"SnatTableIds.SnatTableId", "SnatTableId", pageList{"DescribeSnatTableEntries", "SnatTableEntries.SnatTableEntry", "SnatEntryId", true}},
	}
	for _, table := range tables {
		for _, id := range stringsAt(rows[0], table.path) {
			entries, err := table.list.all(ctx, c.gateway, fields{"RegionId": t.Region, "NatGatewayId": t.ResourceID, table.key: id})
			if err != nil {
				return nil, err
			}
			for _, r := range entries {
				if value(r, table.key) != id || value(r, "NatGatewayId") != t.ResourceID {
					return nil, fmt.Errorf("%s: entry outside requested NAT gateway", table.list.action)
				}
				m, e := c.gatewayEntry(ctx, t, r, table.key, table.list.identity)
				if e != nil {
					return nil, e
				}
				out = append(out, m)
			}
		}
	}
	return out, nil
}

func (c *Client) gatewayEntry(ctx context.Context, t vendor.Target, r fields, key, identity string) (vendor.NATMapping, error) {
	m := vendor.NATMapping{ID: value(r, identity), Status: value(r, "Status")}
	if key == "ForwardTableId" {
		m.Kind, m.ExternalIP, m.ExternalPort, m.InternalIP, m.InternalPort, m.Protocol = "dnat", value(r, "ExternalIp"), value(r, "ExternalPort"), value(r, "InternalIp"), value(r, "InternalPort"), value(r, "IpProtocol")
	} else {
		m.Kind, m.Source, m.ExternalIP = "snat", value(r, "SourceCIDR"), value(r, "SnatIp")
		if m.Source == "" && value(r, "SourceVSwitchId") != "" {
			vs, e := c.gateway(ctx, "DescribeVSwitchAttributes", fields{"RegionId": t.Region, "VSwitchId": value(r, "SourceVSwitchId")})
			if e != nil {
				return m, e
			}
			if value(vs, "VSwitchId") != value(r, "SourceVSwitchId") {
				return m, errors.New("VSwitch scope mismatch")
			}
			m.Source = value(vs, "CidrBlock")
		}
	}
	return m, nil
}
