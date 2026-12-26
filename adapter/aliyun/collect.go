package aliyun

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

type pageReader func(context.Context, string, fields) (fields, error)
type pageList struct {
	action, items, identity string
	numeric                 bool
}

func nested(f fields, path string) any {
	var node any = map[string]any(f)
	for k := range strings.SplitSeq(path, ".") {
		m, ok := node.(map[string]any)
		if !ok {
			return nil
		}
		node = m[k]
	}
	return node
}
func items(f fields, path string) ([]fields, error) {
	node := nested(f, path)
	if node == nil {
		return nil, nil
	}
	arr, ok := node.([]any)
	if !ok {
		return nil, fmt.Errorf("invalid list %s", path)
	}
	rows := make([]fields, 0, len(arr))
	for _, v := range arr {
		row, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid row in %s", path)
		}
		rows = append(rows, row)
	}
	return rows, nil
}
func stringsAt(f fields, path string) []string {
	arr, _ := nested(f, path).([]any)
	var out []string
	for _, v := range arr {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
func (p pageList) all(ctx context.Context, read pageReader, params fields) ([]fields, error) {
	params = maps.Clone(params)
	var rows []fields
	seen := make(map[string]bool)
	total := -1
	for page := 1; ; page++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("page read: %w", err)
		}
		if p.numeric {
			params["PageNumber"], params["PageSize"] = page, 50
		} else {
			params["CurrentPage"], params["PageSize"] = strconv.Itoa(page), "50"
		}
		if p.action == "DescribeTrFirewallsV2List" || p.action == "DescribeTrFirewallV2RoutePolicyList" {
			delete(params, "PageNumber")
			params["CurrentPage"] = page
		}
		if p.action == "DescribeNatFirewallList" {
			delete(params, "PageNumber")
			params["PageNo"] = page
		}
		reply, err := read(ctx, p.action, params)
		if err != nil {
			return nil, err
		}
		count, e := strconv.Atoi(value(reply, "TotalCount"))
		if e != nil || count < 0 || (total >= 0 && count != total) {
			return nil, fmt.Errorf("%s: inconsistent TotalCount", p.action)
		}
		total = count
		batch, err := items(reply, p.items)
		if err != nil {
			return nil, err
		}
		for _, row := range batch {
			id := value(row, p.identity)
			if id == "" || seen[id] {
				return nil, fmt.Errorf("%s: missing or duplicate %s", p.action, p.identity)
			}
			seen[id] = true
		}
		rows = append(rows, batch...)
		if len(rows) == total {
			return rows, nil
		}
		if len(batch) == 0 || len(rows) > total {
			return nil, fmt.Errorf("%s: incomplete pagination", p.action)
		}
	}
}

// Collect reads a whole policy package. Partial pages never produce a complete snapshot.
func (c *Client) Collect(ctx context.Context, t vendor.Target) (vendor.Snapshot, error) {
	if err := c.verify(ctx, t); err != nil {
		return vendor.Snapshot{}, err
	}
	return c.collectVerified(ctx, t, false)
}

// The account has already been checked. During preflight read the table
// about to change last, so no second, unchecked lookup can pick the target.
func (c *Client) collectVerified(ctx context.Context, t vendor.Target, bookLast bool) (vendor.Snapshot, error) {
	snap := vendor.Snapshot{Target: t}
	if err := c.protection(ctx, &snap); err != nil {
		return vendor.Snapshot{}, err
	}
	var err error
	if bookLast {
		snap.Rules, err = c.rules(ctx, t)
		if err != nil {
			return vendor.Snapshot{}, err
		}
	}
	snap.Books, err = c.books(ctx)
	if err != nil {
		return vendor.Snapshot{}, err
	}
	if !bookLast {
		snap.Rules, err = c.rules(ctx, t)
		if err != nil {
			return vendor.Snapshot{}, err
		}
	}
	snap.Complete = true
	snap.ObservedAt = time.Now().UTC()
	return snap, nil
}

func (c *Client) books(ctx context.Context) ([]vendor.Book, error) {
	rows, err := (pageList{"DescribeAddressBook", "Acls", "GroupUuid", false}).all(ctx, c.read, fields{})
	if err != nil {
		return nil, err
	}
	var books []vendor.Book
	for _, row := range rows {
		b, err := book(row)
		if err != nil {
			return nil, err
		}
		books = append(books, b)
	}
	return books, nil
}

func ruleScope(t vendor.Target) (string, fields) {
	switch t.Boundary {
	case "internet":
		return "DescribeControlPolicy", fields{"Direction": t.Direction, "IpVersion": t.IPVersion}
	case "vpc":
		return "DescribeVpcFirewallControlPolicy", fields{"VpcFirewallId": t.ResourceID}
	default:
		return "DescribeNatFirewallControlPolicy", fields{"NatGatewayId": t.ResourceID, "Direction": t.Direction}
	}
}

func (c *Client) rules(ctx context.Context, t vendor.Target) ([]vendor.Rule, error) {
	act, args := ruleScope(t)
	rows, err := (pageList{act, "Policys", "AclUuid", false}).all(ctx, c.read, args)
	if err != nil {
		return nil, err
	}
	out := make([]vendor.Rule, 0, len(rows))
	for _, row := range rows {
		for key, expected := range map[string]string{"MemberUid": t.AccountID, "NatGatewayId": t.ResourceID, "Direction": t.Direction, "IpVersion": t.IPVersion} {
			if got := value(row, key); got != "" && got != expected {
				return nil, fmt.Errorf("%s: %s outside requested scope", act, key)
			}
		}
		r, e := rule(row)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b vendor.Rule) int { return cmp.Compare(a.Order, b.Order) })
	for i, r := range out {
		if r.Order != i+1 {
			return nil, errors.New("cloud firewall returned non-contiguous policy priorities")
		}
	}
	return out, nil
}

func num(f fields, k string) int64 { n, _ := strconv.ParseInt(value(f, k), 10, 64); return n }
func rule(f fields) (vendor.Rule, error) {
	raw, err := json.Marshal(f)
	if err != nil {
		return vendor.Rule{}, fmt.Errorf("encode native Cloud Firewall rule: %w", err)
	}
	r := vendor.Rule{
		UUID:              value(f, "AclUuid"),
		Description:       value(f, "Description"),
		Source:            value(f, "Source"),
		SourceType:        value(f, "SourceType"),
		Destination:       value(f, "Destination"),
		DestinationType:   value(f, "DestinationType"),
		DestPort:          value(f, "DestPort"),
		DestPortType:      value(f, "DestPortType"),
		DestPortGroup:     value(f, "DestPortGroup"),
		Proto:             value(f, "Proto"),
		Action:            value(f, "AclAction"),
		Release:           value(f, "Release"),
		RepeatType:        value(f, "RepeatType"),
		RepeatStartTime:   value(f, "RepeatStartTime"),
		RepeatEndTime:     value(f, "RepeatEndTime"),
		DomainResolveType: value(f, "DomainResolveType"),
		Applications:      stringsAt(f, "ApplicationNameList"),
		Order:             int(num(f, "Order")),
		StartTime:         num(f, "StartTime"),
		EndTime:           num(f, "EndTime"),
		HitTimes:          num(f, "HitTimes"),
		HitLastTime:       num(f, "HitLastTime"),
		Raw:               raw,
	}
	if len(r.Applications) == 0 && value(f, "ApplicationName") != "" {
		r.Applications = []string{value(f, "ApplicationName")}
	}
	if len(r.Applications) == 0 {
		r.Unsupported = append(r.Unsupported, "missing application criteria")
	}
	for _, k := range []string{"SourceGroupType", "DestinationGroupType"} {
		if kind := value(f, k); kind != "" && !slices.Contains([]string{"ip", "ipv6"}, kind) {
			r.Unsupported = append(r.Unsupported, k+"="+kind)
		}
	}
	days, _ := f["RepeatDays"].([]any)
	for _, d := range days {
		n, ok := d.(json.Number)
		if !ok {
			return r, errors.New("invalid RepeatDays")
		}
		v, e := n.Int64()
		if e != nil {
			return r, fmt.Errorf("parse RepeatDays: %w", e)
		}
		r.RepeatDays = append(r.RepeatDays, v)
	}
	return r, nil
}

func book(f fields) (vendor.Book, error) {
	raw, err := json.Marshal(f)
	if err != nil {
		return vendor.Book{}, fmt.Errorf("encode native address book: %w", err)
	}
	b := vendor.Book{UUID: value(f, "GroupUuid"), Name: value(f, "GroupName"), Type: value(f, "GroupType"), Description: value(f, "Description"), Members: stringsAt(f, "AddressList"), Raw: raw}
	rows, err := items(f, "Addresses")
	if err != nil {
		return b, err
	}
	var annotated []string
	for _, r := range rows {
		annotated = append(annotated, value(r, "Address"))
	}
	switch {
	case len(b.Members) == 0:
		b.Members = annotated
	case len(annotated) > 0:
		native := slices.Clone(b.Members)
		slices.Sort(native)
		slices.Sort(annotated)
		if !slices.Equal(native, annotated) {
			return b, fmt.Errorf("address book %s: AddressList and Addresses disagree", b.UUID)
		}
	}

	b.Dynamic = !slices.Contains([]string{"ip", "ipv6", "port", "domain"}, b.Type) || num(f, "AutoAddTagEcs") != 0 || value(f, "AckClusterConnectorId") != "" || value(f, "TagRelation") != ""
	for _, key := range []string{"AckNamespaces", "AckLabels", "TagList", "AssetMemberUids", "AssetRegionResourceTypes"} {
		if xs, _ := f[key].([]any); len(xs) > 0 {
			b.Dynamic = true
		}
	}
	if count := value(f, "AddressListCount"); count != "" && int64(len(b.Members)) != num(f, "AddressListCount") {
		b.Dynamic = true
	}
	return b, nil
}
