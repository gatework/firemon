package aliyun

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// LogFilter scopes session evidence to one concrete flow, policy and time window.
type LogFilter struct {
	RuleID, Source, Destination, Protocol string
	Port                                  int
	Start, End                            time.Time
}

// Log identifies the final access-control decision reported by DescribeTrafficLog.
type Log struct {
	RuleID, Source, Destination, Protocol, Direction, Action, RequestID string
	Port                                                                int
	Start, End                                                          time.Time
}

// TrafficLogs returns only sessions whose final decision, rule UUID, tuple and
// timestamps can be correlated with the requested change.
func (c *Client) TrafficLogs(ctx context.Context, t vendor.Target, f LogFilter) ([]Log, error) {
	if err := c.verify(ctx, t); err != nil {
		return nil, err
	}
	if f.Start.IsZero() || !f.End.After(f.Start) || f.RuleID == "" || f.Port < 0 || f.Port > 65535 || f.Protocol == "" {
		return nil, errors.New("flow evidence requires an exact rule, protocol, port and time window")
	}
	if _, err := netip.ParseAddr(f.Source); err != nil {
		return nil, fmt.Errorf("flow evidence source: %w", err)
	}
	if _, err := netip.ParseAddr(f.Destination); err != nil {
		return nil, fmt.Errorf("flow evidence destination: %w", err)
	}
	uid, err := strconv.ParseInt(t.AccountID, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid account UID: %w", err)
	}
	args := fields{
		"MemberUid":       uid,
		"RuleId":          f.RuleID,
		"RuleSourceFinal": "3",
		"SrcIP":           f.Source,
		"DstIP":           f.Destination,
		"IpProtocol":      strings.ToLower(f.Protocol),
		"StartTime":       strconv.FormatInt(f.Start.Unix(), 10),
		"EndTime":         strconv.FormatInt(f.End.Unix(), 10),
		"IpVersion":       t.IPVersion,
		"PageSize":        "50",
	}
	if f.Port > 0 {
		args["DstPort"] = strconv.Itoa(f.Port)
	}
	if t.Direction == "in" || t.Direction == "out" {
		args["Direction"] = t.Direction
	}
	args["AssetRegion"] = t.Region
	switch t.Boundary {
	case "internet":
		args["FirewallType"] = "InternetFirewall"
	case "nat":
		args["FirewallType"] = "NatFirewall"
		args["NatGatewayId"] = t.ResourceID
	case "vpc":
		args["FirewallType"] = "VpcFirewall"
		firewalls, e := c.vpcFirewalls(ctx, t)
		if e != nil {
			return nil, e
		}
		var logs []Log
		for _, fw := range firewalls {
			args["VpcFirewallId"] = value(fw, "VpcFirewallId")
			batch, e := c.logPages(ctx, args, t, f)
			if e != nil {
				return nil, e
			}
			logs = append(logs, batch...)
		}
		return logs, nil
	}
	return c.logPages(ctx, args, t, f)
}

func (c *Client) logPages(ctx context.Context, args fields, t vendor.Target, f LogFilter) ([]Log, error) {
	delete(args, "QueryId")
	var out []Log
	total, received := -1, 0
	for page := 1; ; page++ {
		args["CurrentPage"] = strconv.Itoa(page)
		reply, err := c.read(ctx, "DescribeTrafficLog", args)
		if err != nil {
			return nil, err
		}
		info, _ := reply["PageInfo"].(map[string]any)
		n, e := strconv.Atoi(value(info, "TotalCount"))
		if e != nil || n < 0 {
			return nil, errors.New("DescribeTrafficLog: log query has no completed page")
		}
		if total >= 0 && total != n {
			return nil, errors.New("DescribeTrafficLog: page count changed")
		}
		if value(info, "CurrentPage") != strconv.Itoa(page) {
			return nil, errors.New("DescribeTrafficLog: unexpected current page")
		}
		total = n
		rows, e := items(reply, "DataList")
		if e != nil {
			return nil, e
		}
		for _, r := range rows {
			if id, ok := args["VpcFirewallId"].(string); ok && value(r, "VpcFirewallId") != id {
				continue
			}
			if log, ok := matchingLog(r, t, f); ok {
				log.RequestID = value(reply, "RequestId")
				out = append(out, log)
			}
		}
		received += len(rows)
		if received == total {
			return out, nil
		}
		if len(rows) == 0 || received > total {
			return nil, errors.New("DescribeTrafficLog: incomplete pagination")
		}
		if q := value(reply, "QueryId"); q != "" {
			args["QueryId"] = q
		}
	}
}

func matchingLog(r fields, t vendor.Target, f LogFilter) (Log, bool) {
	// An omitted or malformed field is not evidence for an explicit zero.
	port, portErr := strconv.ParseUint(value(r, "DstPort"), 10, 16)
	start, startErr := strconv.ParseInt(value(r, "StartTime"), 10, 64)
	end, endErr := strconv.ParseInt(value(r, "EndTime"), 10, 64)
	if portErr != nil || startErr != nil || endErr != nil {
		return Log{}, false
	}
	l := Log{
		RuleID:      value(r, "RuleId"),
		Source:      value(r, "SrcIP"),
		Destination: value(r, "DstIP"),
		Protocol:    strings.ToLower(value(r, "IpProtocol")),
		Direction:   value(r, "Direction"),
		Port:        int(port),
		Start:       time.Unix(start, 0).UTC(),
		End:         time.Unix(end, 0).UTC(),
	}
	if value(r, "RuleSource") != "3" || l.RuleID != f.RuleID || l.Source != f.Source || l.Destination != f.Destination || l.Protocol != strings.ToLower(f.Protocol) || l.Port != f.Port {
		return Log{}, false
	}
	if l.Start.Before(f.Start) || l.End.Before(l.Start) || l.End.After(f.End) || value(r, "MemberUid") != t.AccountID {
		return Log{}, false
	}
	if (t.Direction == "in" || t.Direction == "out") && t.Direction != l.Direction {
		return Log{}, false
	}
	if region := value(r, "RegionId"); region != "" && region != t.Region {
		return Log{}, false
	}
	switch value(r, "RuleResult") {
	case "0":
		l.Action = "accept"
	case "1":
		l.Action = "alert"
	case "2":
		l.Action = "drop"
	default:
		return Log{}, false
	}
	return l, true
}
