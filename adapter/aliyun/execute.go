package aliyun

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// ErrNotSent marks failures proven to occur before the mutation RPC.
var ErrNotSent = errors.New("cloud operation was not sent")

// ErrDrift identifies a changed policy package at the last pre-dispatch check.
var ErrDrift = errors.New("cloud operation: policy, address books or protection differ from the verified prefix")

// Receipt is the cloud's acknowledgement. A new UUID comes only from the provider.
type Receipt struct {
	RequestID string `json:"request_id"`
	UUID      string `json:"uuid"`
}

// Execute sends at most one mutation after confirming the full expected
// state. The provider does not offer a conditional write for these actions.
// An ambiguous response is an error for the caller to reconcile by reading state.
func (c *Client) Execute(ctx context.Context, expected vendor.Snapshot, op vendor.Operation) (Receipt, error) {
	if op.Verb == "create" && op.UUID != "" || op.Verb != "create" && (op.UUID == "" || strings.HasPrefix(op.UUID, "$")) || strings.HasPrefix(op.Before, "$") {
		return Receipt{}, fmt.Errorf("%w: operation requires resolved resource identities", ErrNotSent)
	}
	live, err := c.preflight(ctx, expected, op)
	if err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	var action, key string
	var args fields
	switch op.Kind {
	case "policy":
		action, args, err = policyRequest(live, op)
		key = "AclUuid"
	case "book":
		action, args, err = bookRequest(live.Books, op)
		key = "GroupUuid"
	default:
		return Receipt{}, fmt.Errorf("%w: unsupported operation kind", ErrNotSent)
	}
	if err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrNotSent, err)
	}
	if err := ctx.Err(); err != nil {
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

func (c *Client) preflight(ctx context.Context, expected vendor.Snapshot, op vendor.Operation) (vendor.Snapshot, error) {
	if !expected.Complete || !expected.Protected {
		return vendor.Snapshot{}, errors.New("a verified complete and protected baseline is required")
	}
	t := expected.Target
	if err := c.verify(ctx, t); err != nil {
		return vendor.Snapshot{}, err
	}
	if op.Kind == "policy" && op.Verb == "move" && t.Boundary != "internet" {
		_, position, err := orderFor(expected.Rules, op)
		if err != nil {
			return vendor.Snapshot{}, err
		}
		if err := c.verifyMoveRange(ctx, t, position, len(expected.Rules)); err != nil {
			return vendor.Snapshot{}, err
		}
	}
	live, err := c.collectVerified(ctx, t, op.Kind == "book")
	if err != nil {
		return vendor.Snapshot{}, err
	}
	ok, err := vendor.Matches(expected, live, nil)
	if err != nil || !ok {
		return vendor.Snapshot{}, errors.Join(ErrDrift, err)
	}
	return live, nil
}

// Request builders only use the verified observation and never perform I/O.
func policyRequest(live vendor.Snapshot, op vendor.Operation) (string, fields, error) {
	t := live.Target
	_, newOrder, err := orderFor(live.Rules, op)
	if err != nil {
		return "", nil, err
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

func bookRequest(books []vendor.Book, op vendor.Operation) (string, fields, error) {
	args := fields{}
	if op.Verb != "create" {
		i := slices.IndexFunc(books, func(b vendor.Book) bool { return b.UUID == op.UUID })
		if i < 0 {
			return "", nil, errors.New("address book outside target account")
		}
		// ReferenceCount is operational metadata and is not part of the
		// policy fingerprint. Require explicit zero in this very observation.
		var usage struct {
			Count json.Number `json:"ReferenceCount"`
		}
		if err := json.Unmarshal(books[i].Raw, &usage); err != nil || usage.Count.String() != "0" {
			return "", nil, errors.New("shared address book must have zero confirmed references")
		}
		if op.Book != nil && op.Book.Type != books[i].Type {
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
