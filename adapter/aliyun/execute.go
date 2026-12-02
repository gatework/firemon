package aliyun

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// ErrNotSent marks failures proven to occur before the mutation RPC.
var ErrNotSent = errors.New("cloud operation was not sent")

// Receipt is the cloud's acknowledgement. A new UUID comes only from the provider.
type Receipt struct {
	RequestID string `json:"request_id"`
	UUID      string `json:"uuid"`
}

// Execute sends at most one mutation after checking account and table ownership.
// An ambiguous response is an error for the caller to reconcile by reading state.
func (c *Client) Execute(ctx context.Context, t vendor.Target, op vendor.Operation) (Receipt, error) {
	if err := c.verify(ctx, t); err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	if op.Verb == "create" && op.UUID != "" || op.Verb != "create" && (op.UUID == "" || strings.HasPrefix(op.UUID, "$")) || strings.HasPrefix(op.Before, "$") {
		return Receipt{}, fmt.Errorf("%w: operation requires resolved resource identities", ErrNotSent)
	}
	var action, key string
	var args fields
	var err error
	switch op.Kind {
	case "policy":
		action, args, err = c.policyRequest(ctx, t, op)
		key = "AclUuid"
	case "book":
		action, args, err = c.bookRequest(ctx, op)
		key = "GroupUuid"
	default:
		return Receipt{}, fmt.Errorf("%w: unsupported operation kind", ErrNotSent)
	}
	if err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	result, err := c.write(ctx, action, args)
	if err != nil {
		return Receipt{}, err
	}
	r := Receipt{RequestID: value(result, "RequestId"), UUID: op.UUID}
	if op.Verb == "create" {
		r.UUID = value(result, key)
		if r.UUID == "" {
			return r, fmt.Errorf("%s acknowledged without %s; reconcile before retry", action, key)
		}
	}
	return r, nil
}

func orderFor(rules []vendor.Rule, op vendor.Operation) (oldOrder, newOrder int, err error) {
	next := len(rules) + 1
	for _, rule := range rules {
		if rule.UUID == op.UUID {
			oldOrder = rule.Order
		}
		if rule.UUID == op.Before {
			newOrder = rule.Order
		}
	}
	if op.Verb != "create" && oldOrder == 0 {
		return 0, 0, errors.New("policy UUID outside target table")
	}
	if op.Before != "" && newOrder == 0 {
		return 0, 0, errors.New("insertion anchor outside target table")
	}
	if op.Before != "" && op.Before == op.UUID {
		return 0, 0, errors.New("policy cannot be placed before itself")
	}
	if newOrder == 0 {
		newOrder = next
	}
	if op.Verb == "move" && oldOrder < newOrder {
		newOrder--
	}
	return oldOrder, newOrder, nil
}

func (c *Client) policyRequest(ctx context.Context, t vendor.Target, op vendor.Operation) (string, fields, error) {
	rules, err := c.rules(ctx, t)
	if err != nil {
		return "", nil, err
	}
	_, newOrder, err := orderFor(rules, op)
	if err != nil {
		return "", nil, err
	}
	if op.Verb == "move" && t.Boundary != "internet" {
		if err := c.verifyMoveRange(ctx, t, newOrder, len(rules)); err != nil {
			return "", nil, err
		}
	}
	args := fields{}
	if op.Verb == "create" || op.Verb == "update" {
		if op.Rule == nil || len(op.Rule.Unsupported) > 0 {
			return "", nil, errors.New("policy requires a complete writable definition")
		}
		args, err = ruleParams(*op.Rule, t)
		if err != nil {
			return "", nil, err
		}
	}
	if op.Verb != "create" {
		args["AclUuid"] = op.UUID
	}
	if op.Verb == "create" {
		args["NewOrder"] = strconv.Itoa(newOrder)
		if op.Before == "" {
			// All three create APIs support -1 for append. Moves take a concrete,
			// existing ordinal within the observed priority range.
			args["NewOrder"] = "-1"
		}
	}
	switch t.Boundary {
	case "internet":
		if op.Verb == "move" {
			return "ModifyControlPolicyPriority", fields{"AclUuid": op.UUID, "Order": strconv.Itoa(newOrder)}, nil
		}
		args["Direction"] = t.Direction
		if op.Verb == "create" {
			args["IpVersion"] = t.IPVersion
		}
		args["ClientToken"] = rand.Text()
		return mutation(op.Verb, "AddControlPolicy", "ModifyControlPolicy", "DeleteControlPolicy", args)
	case "vpc":
		args["VpcFirewallId"] = t.ResourceID
		if op.Verb == "move" {
			args["NewOrder"] = strconv.Itoa(newOrder)
			return "ModifyVpcFirewallControlPolicyPosition", args, nil
		}
		return mutation(op.Verb, "CreateVpcFirewallControlPolicy", "ModifyVpcFirewallControlPolicy", "DeleteVpcFirewallControlPolicy", args)
	default:
		args["NatGatewayId"], args["Direction"] = t.ResourceID, t.Direction
		if op.Verb == "create" {
			args["IpVersion"] = t.IPVersion
		}
		if op.Verb == "move" {
			args["NewOrder"] = newOrder
			return "ModifyNatFirewallControlPolicyPosition", args, nil
		}
		return mutation(op.Verb, "CreateNatFirewallControlPolicy", "ModifyNatFirewallControlPolicy", "DeleteNatFirewallControlPolicy", args)
	}
}
func (c *Client) verifyMoveRange(ctx context.Context, t vendor.Target, order, tableSize int) error {
	action, args := "DescribeVpcFirewallPolicyPriorUsed", fields{"VpcFirewallId": t.ResourceID}
	if t.Boundary == "nat" {
		action, args = "DescribeNatFirewallPolicyPriorUsed", fields{"NatGatewayId": t.ResourceID, "Direction": t.Direction, "IpVersion": t.IPVersion}
	}
	body, err := c.read(ctx, action, args)
	if err != nil {
		return err
	}
	start, end := num(body, "Start"), num(body, "End")
	if start != 1 || end != int64(tableSize) || int64(order) < start || int64(order) > end {
		return errors.New("cloud priority range does not match the observed policy table")
	}
	return nil
}

func mutation(verb, add, update, del string, f fields) (string, fields, error) {
	switch verb {
	case "create":
		return add, f, nil
	case "update":
		return update, f, nil
	case "delete":
		return del, f, nil
	default:
		return "", nil, fmt.Errorf("unsupported mutation %q", verb)
	}
}

func ruleParams(r vendor.Rule, t vendor.Target) (fields, error) {
	if r.Description == "" || r.Action == "" || r.Proto == "" || r.SourceType == "" || r.Source == "" || r.DestinationType == "" || r.Destination == "" || r.Release == "" || len(r.Applications) == 0 {
		return nil, errors.New("missing Cloud Firewall policy criteria")
	}
	f := fields{
		"AclAction":           r.Action,
		"Proto":               strings.ToUpper(r.Proto),
		"SourceType":          r.SourceType,
		"Source":              r.Source,
		"DestinationType":     r.DestinationType,
		"Destination":         r.Destination,
		"Release":             r.Release,
		"Description":         r.Description,
		"ApplicationNameList": r.Applications,
	}
	for k, v := range map[string]string{"DestPort": r.DestPort, "DestPortType": r.DestPortType, "DestPortGroup": r.DestPortGroup, "RepeatType": r.RepeatType, "RepeatStartTime": r.RepeatStartTime, "RepeatEndTime": r.RepeatEndTime, "DomainResolveType": r.DomainResolveType} {
		if v != "" {
			f[k] = v
		}
	}
	if t.Boundary == "nat" && r.DomainResolveType != "" {
		i, err := strconv.Atoi(r.DomainResolveType)
		if err != nil {
			return nil, fmt.Errorf("NAT DomainResolveType: %w", err)
		}
		f["DomainResolveType"] = i
	}
	if r.StartTime != 0 {
		f["StartTime"] = r.StartTime
	}
	if r.EndTime != 0 {
		f["EndTime"] = r.EndTime
	}
	if len(r.RepeatDays) > 0 {
		f["RepeatDays"] = r.RepeatDays
	}
	return f, nil
}

func (c *Client) bookRequest(ctx context.Context, op vendor.Operation) (string, fields, error) {
	args := fields{}
	if op.Verb != "create" {
		rows, err := (pageList{"DescribeAddressBook", "Acls", "GroupUuid", false}).all(ctx, c.read, fields{"GroupUuid": op.UUID})
		if err != nil {
			return "", nil, err
		}
		if len(rows) != 1 || value(rows[0], "GroupUuid") != op.UUID {
			return "", nil, errors.New("address book outside target account")
		}
		if value(rows[0], "ReferenceCount") != "0" {
			return "", nil, errors.New("shared address book must have zero confirmed references")
		}
		if op.Book != nil && op.Book.Type != value(rows[0], "GroupType") {
			return "", nil, errors.New("address book type is immutable")
		}
		args["GroupUuid"] = op.UUID
	}
	if op.Verb != "delete" {
		b := op.Book
		if b == nil || b.Name == "" || b.Description == "" || b.Dynamic || !slices.Contains([]string{"ip", "ipv6", "domain", "port"}, b.Type) || len(b.Members) == 0 {
			return "", nil, errors.New("expected static address or port book")
		}
		args["GroupName"], args["Description"], args["AddressList"] = b.Name, b.Description, strings.Join(b.Members, ",")
		if op.Verb == "create" {
			args["GroupType"] = b.Type
		} else {
			args["ModifyMode"], args["ClientToken"] = "Cover", rand.Text()
		}
	}
	return mutation(op.Verb, "AddAddressBook", "ModifyAddressBook", "DeleteAddressBook", args)
}
