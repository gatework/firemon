package aliyun

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	"github.com/alibabacloud-go/tea/dara"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func clientFor(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewServer(h)
	t.Cleanup(server.Close)
	cfg := (&openapi.Config{}).SetRegionId("cn-hangzhou").SetEndpoint(strings.TrimPrefix(server.URL, "http://")).SetProtocol("HTTP").SetAccessKeyId("offline-id").SetAccessKeySecret("offline-secret")
	cfg.RetryOptions = &dara.RetryOptions{Retryable: false, MaxAttempts: 1}
	c, err := newClient("cn-hangzhou", cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func target(boundary string) vendor.Target {
	t := vendor.Target{ID: "fw", Boundary: boundary, AccountID: "123456", Region: "cn-hangzhou", Direction: "out", IPVersion: "4"}
	switch boundary {
	case "vpc":
		t.ResourceID = "cen-fixture"
		t.Direction = ""
	case "nat":
		t.ResourceID = "ngw-fixture"
	}
	return t
}
func answer(t *testing.T, w http.ResponseWriter, data fields) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	data["RequestId"] = "offline-request"
	if err := json.NewEncoder(w).Encode(data); err != nil {
		t.Error(err)
	}
}
func policy(action string) fields {
	return fields{"AclUuid": "acl-baseline", "Order": 1, "Description": "example", "Release": "true", "Source": "192.0.2.1/32", "SourceType": "net", "Destination": "198.51.100.2/32", "DestinationType": "net", "Proto": "TCP", "ApplicationNameList": []string{"ANY"}, "DestPort": "443", "DestPortType": "port", "AclAction": action}
}
func fixture(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if err := r.ParseForm(); err != nil {
		t.Error(err)
	}
	act := r.Header.Get("x-acs-action")
	page := r.Form.Get("CurrentPage")
	switch act {
	case "GetCallerIdentity":
		answer(t, w, fields{"AccountId": "123456"})
	case "DescribeAddressBook":
		b := "book-1"
		if page == "2" {
			b = "book-2"
		}
		answer(t, w, fields{"TotalCount": "2", "Acls": []fields{{"GroupUuid": b, "GroupName": b, "GroupType": "port", "AddressList": []string{"80/81"}}}})
	case "DescribePolicyAdvancedConfig":
		answer(t, w, fields{"InternetSwitch": "on", "Eips": []string{"192.0.2.1"}})
	case "DescribeAssetList":
		answer(t, w, fields{"TotalCount": 1, "Assets": []fields{{"InternetAddress": "192.0.2.1", "RegionID": "cn-hangzhou", "IpVersion": 4, "ProtectStatus": "open", "MemberUid": 123456}}})
	case "DescribeControlPolicy", "DescribeNatFirewallControlPolicy", "DescribeVpcFirewallControlPolicy":
		answer(t, w, fields{"TotalCount": "1", "Policys": []fields{policy("drop")}})
	case "DescribeVpcFirewallAclGroupList":
		answer(t, w, fields{"TotalCount": 1, "AclGroupList": []fields{{"AclGroupId": "cen-fixture", "MemberUid": "123456", "AclConfig": fields{"StrictMode": 0}}}})
	case "DescribeTrFirewallsV2List":
		answer(t, w, fields{"TotalCount": "0"})
	case "DescribeNatFirewallPolicyPriorUsed", "DescribeVpcFirewallPolicyPriorUsed":
		answer(t, w, fields{"Start": 1, "End": 1})
	case "DescribeVpcFirewallCenList":
		answer(t, w, fields{"TotalCount": 1, "VpcFirewalls": []fields{{"VpcFirewallId": "vfw-fixture", "CenId": "cen-fixture", "FirewallSwitchStatus": "opened"}}})
	case "DescribeNatFirewallAclGroupList":
		answer(t, w, fields{"NatFirewalls": []fields{{"NatGatewayId": "ngw-fixture", "RegionNo": "cn-hangzhou"}}})
	case "DescribeNatFirewallList":
		answer(t, w, fields{"TotalCount": 1, "NatFirewallList": []fields{{"ProxyId": "nat-fw", "NatGatewayId": "ngw-fixture", "RegionId": "cn-hangzhou", "ProxyStatus": "normal", "StrictMode": 1}}})
	case "DescribeNatGateways":
		answer(t, w, fields{"TotalCount": 1, "NatGateways": fields{"NatGateway": []fields{{"NatGatewayId": "ngw-fixture", "SnatTableIds": fields{"SnatTableId": []string{"stb-fixture"}}, "ForwardTableIds": fields{"ForwardTableId": []string{"ftb-fixture"}}}}}})
	case "DescribeSnatTableEntries":
		answer(t, w, fields{"TotalCount": 1, "SnatTableEntries": fields{"SnatTableEntry": []fields{{"SnatEntryId": "snat", "SnatTableId": "stb-fixture", "NatGatewayId": "ngw-fixture", "SnatIp": "192.0.2.11", "SourceCIDR": "10.1.0.0/16", "Status": "Available"}}}})
	case "DescribeForwardTableEntries":
		answer(t, w, fields{"TotalCount": 1, "ForwardTableEntries": fields{"ForwardTableEntry": []fields{{"ForwardEntryId": "dnat", "ForwardTableId": "ftb-fixture", "NatGatewayId": "ngw-fixture", "ExternalIp": "192.0.2.11", "InternalIp": "10.1.0.1", "ExternalPort": "443", "InternalPort": "9443", "IpProtocol": "tcp", "Status": "Available"}}}})
	default:
		t.Errorf("unexpected SDK action %q", act)
		http.Error(w, "unexpected", http.StatusBadRequest)
	}
}
func baseline(t *testing.T, c *Client, boundary string) vendor.Snapshot {
	t.Helper()
	s, err := c.Collect(t.Context(), target(boundary))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignedBoundaryCollections(t *testing.T) {
	for _, b := range []string{"internet", "vpc", "nat"} {
		t.Run(b, func(t *testing.T) {
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") == "" {
					t.Error("missing SDK signature")
				}
				fixture(t, w, r)
			})
			s, err := c.Collect(t.Context(), target(b))
			if err != nil {
				t.Fatal(err)
			}
			if !s.Complete || !s.Protected || len(s.Rules) != 1 || len(s.Books) != 2 || s.Rules[0].Action != "drop" || len(s.Rules[0].Raw) == 0 {
				t.Fatalf("incomplete collection %+v", s)
			}
			if b != "internet" {
				for _, p := range s.Protection {
					if p.ParentID != s.Target.ResourceID {
						t.Errorf("missing target binding for %s: %+v", b, p)
					}
				}
			}
			if b == "nat" && (len(s.NATMappings) != 2 || s.NATMappings[0].InternalPort != "9443" || s.NATMappings[1].Source != "10.1.0.0/16") {
				t.Fatalf("mappings = %+v", s.NATMappings)
			}
		})
	}
}
func TestWriteReceiptScopeAndSingleAttempt(t *testing.T) {
	for _, b := range []string{"internet", "vpc", "nat"} {
		t.Run(b, func(t *testing.T) {
			var attempts atomic.Int32
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Header.Get("x-acs-action") {
				case "AddControlPolicy", "CreateVpcFirewallControlPolicy", "CreateNatFirewallControlPolicy":
					attempts.Add(1)
					if (attempts.Load() == 1 && r.FormValue("NewOrder") != "1") || (attempts.Load() == 2 && r.FormValue("NewOrder") != "-1") {
						t.Error("incorrect insertion order")
					}
					switch b {
					case "internet":
						if r.FormValue("Direction") != "out" || r.FormValue("ClientToken") == "" {
							t.Error("missing Internet scope or token")
						}
					case "vpc":
						if r.FormValue("VpcFirewallId") != "cen-fixture" {
							t.Error("incorrect VPC group")
						}
					case "nat":
						if r.FormValue("NatGatewayId") != "ngw-fixture" {
							t.Error("incorrect NAT gateway")
						}
					}
					if attempts.Load() == 1 {
						answer(t, w, fields{"AclUuid": "real-uuid"})
						return
					}
					w.WriteHeader(http.StatusServiceUnavailable)
					answer(t, w, fields{"Code": "Throttling", "Message": "offline"})
				default:
					fixture(t, w, r)
				}
			})
			r := vendor.Rule{Action: "accept", Description: "approved", SourceType: "net", Source: "192.0.2.1/32", DestinationType: "net", Destination: "198.51.100.2/32", Proto: "TCP", Applications: []string{"ANY"}, Release: "true", DestPort: "443", DestPortType: "port"}
			op := vendor.Operation{Kind: "policy", Verb: "create", Before: "acl-baseline", Rule: &r}
			before := baseline(t, c, b)
			got, err := c.Execute(t.Context(), before, op)
			if err != nil || got.RequestID == "" || got.UUID != "real-uuid" {
				t.Fatalf("receipt %+v err %v", got, err)
			}
			op.Before = ""
			if _, err := c.Execute(t.Context(), before, op); err == nil || attempts.Load() != 2 {
				t.Fatalf("mutation retried attempts=%d error=%v", attempts.Load(), err)
			}
			other := before
			other.Target.AccountID = "654321"
			if _, err := c.Execute(t.Context(), other, op); err == nil || attempts.Load() != 2 {
				t.Fatalf("identity mismatch allowed")
			}
		})
	}
}
func TestRejectPartialCollectionAndCancellation(t *testing.T) {
	c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-acs-action") == "DescribeControlPolicy" {
			answer(t, w, fields{"TotalCount": "2", "Policys": []fields{policy("accept")}})
			return
		}
		fixture(t, w, r)
	})
	snap, err := c.Collect(t.Context(), target("internet"))
	if err == nil || snap.Complete {
		t.Fatal("duplicate page returned as a complete snapshot")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.Collect(ctx, target("internet")); err == nil {
		t.Fatal("canceled collection completed")
	}
}
func TestCorrelateFinalLog(t *testing.T) {
	f := LogFilter{RuleID: "acl", Source: "192.0.2.1", Destination: "198.51.100.2", Protocol: "tcp", Port: 443, Start: time.Unix(100, 0), End: time.Unix(200, 0)}
	c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-acs-action") != "DescribeTrafficLog" {
			fixture(t, w, r)
			return
		}
		if r.FormValue("FirewallType") != "InternetFirewall" || r.FormValue("RuleSourceFinal") != "3" {
			t.Error("missing final ACL filter")
		}
		rows := []fields{}
		for _, source := range []string{"1", "3"} {
			rows = append(rows, fields{"RuleId": "acl", "Direction": "out", "SrcIP": f.Source, "DstIP": f.Destination, "IpProtocol": "tcp", "DstPort": 443, "MemberUid": "123456", "StartTime": 110, "EndTime": 150, "RuleSource": source, "RuleResult": 0})
		}
		answer(t, w, fields{"PageInfo": fields{"CurrentPage": 1, "TotalCount": 2}, "DataList": rows})
	})
	logs, err := c.TrafficLogs(t.Context(), target("internet"), f)
	if err != nil || len(logs) != 1 || logs[0].Action != "accept" {
		t.Fatalf("logs=%+v err=%v", logs, err)
	}
}

func TestMutationRouting(t *testing.T) {
	rule := vendor.Rule{
		Description: "test change", SourceType: "net", Source: "192.0.2.1/32",
		DestinationType: "net", Destination: "198.51.100.2/32", Proto: "TCP",
		Action: "drop", Release: "true", Applications: []string{"ANY"}, DestPortType: "port", DestPort: "443",
	}
	for _, tc := range []struct{ boundary, verb, action string }{
		{"internet", "update", "ModifyControlPolicy"}, {"internet", "delete", "DeleteControlPolicy"}, {"internet", "move", "ModifyControlPolicyPriority"},
		{"vpc", "update", "ModifyVpcFirewallControlPolicy"}, {"vpc", "delete", "DeleteVpcFirewallControlPolicy"}, {"vpc", "move", "ModifyVpcFirewallControlPolicyPosition"},
		{"nat", "update", "ModifyNatFirewallControlPolicy"}, {"nat", "delete", "DeleteNatFirewallControlPolicy"}, {"nat", "move", "ModifyNatFirewallControlPolicyPosition"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			var writes atomic.Int32
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("x-acs-action") == tc.action {
					writes.Add(1)
					if r.FormValue("AclUuid") != "acl-baseline" {
						t.Error("wrong target rule")
					}
					if tc.verb == "move" && r.FormValue("NewOrder") != "1" && r.FormValue("Order") != "1" {
						t.Error("wrong position")
					}
					answer(t, w, fields{})
					return
				}
				fixture(t, w, r)
			})
			op := vendor.Operation{Kind: "policy", Verb: tc.verb, UUID: "acl-baseline"}
			if tc.verb == "update" {
				op.Rule = &rule
			}
			before := baseline(t, c, tc.boundary)
			if _, err := c.Execute(t.Context(), before, op); err != nil {
				t.Fatal(err)
			}
			op.UUID = "invalid"
			if _, err := c.Execute(t.Context(), before, op); !errors.Is(err, ErrNotSent) || writes.Load() != 1 {
				t.Fatalf("invalid UUID submission %d, %v", writes.Load(), err)
			}
		})
	}
}

func TestSharedBookMutation(t *testing.T) {
	var refs, writes atomic.Int32
	c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("x-acs-action") {
		case "DescribeAddressBook":
			answer(t, w, fields{"TotalCount": "1", "Acls": []fields{{"GroupType": "port", "GroupName": "shared ports", "GroupUuid": "group-1", "ReferenceCount": refs.Load()}}})
		case "AddAddressBook", "ModifyAddressBook", "DeleteAddressBook":
			writes.Add(1)
			if r.Header.Get("x-acs-action") != "DeleteAddressBook" && r.FormValue("AddressList") != "443,8000/8100" {
				t.Error("incorrect static port book")
			}
			answer(t, w, fields{"GroupUuid": "group-1"})
		default:
			fixture(t, w, r)
		}
	})
	b := vendor.Book{Name: "shared ports", Type: "port", Description: "approved", Members: []string{"443", "8000/8100"}}
	op := vendor.Operation{Kind: "book", Verb: "create", Book: &b}
	before := baseline(t, c, "internet")
	rec, err := c.Execute(t.Context(), before, op)
	if err != nil || rec.UUID != "group-1" {
		t.Fatalf("create receipt %v / %v", rec, err)
	}
	op.Verb, op.UUID = "update", rec.UUID
	if _, err := c.Execute(t.Context(), before, op); err != nil {
		t.Fatal(err)
	}
	refs.Store(1)
	for _, verb := range []string{"update", "delete"} {
		op.Verb = verb
		if _, err := c.Execute(t.Context(), before, op); !errors.Is(err, ErrNotSent) {
			t.Fatalf("shared book mutation sent: %v", err)
		}
	}
	refs.Store(0)
	op.Book = nil
	if _, err := c.Execute(t.Context(), before, op); err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 3 {
		t.Fatal("unexpected shared book writes")
	}
}

func TestPublicControlPlaneIsIndependentOfAssetRegion(t *testing.T) {
	for _, tc := range []struct{ region, endpoint string }{
		{"cn-hangzhou", "cloudfw.aliyuncs.com"},
		{"cn-shanghai", "cloudfw.aliyuncs.com"},
		{"ap-southeast-3", "cloudfw.ap-southeast-1.aliyuncs.com"},
	} {
		cfg := (&openapi.Config{}).SetRegionId(tc.region).SetAccessKeyId("offline-id").SetAccessKeySecret("offline-secret")
		c, err := newClient(tc.region, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if *c.cloud.Endpoint != tc.endpoint || *c.network.RegionId != tc.region || *c.network.Endpoint == tc.endpoint || *c.identity.Endpoint == tc.endpoint {
			t.Fatalf("incorrect product endpoints for %s: Cloudfw %s, VPC %s, STS %s", tc.region, *c.cloud.Endpoint, *c.network.Endpoint, *c.identity.Endpoint)
		}
	}
}

func TestLogRequiresExplicitTupleAndTimes(t *testing.T) {
	f := LogFilter{RuleID: "acl", Source: "192.0.2.1", Destination: "198.51.100.2", Protocol: "tcp", Port: 0, Start: time.Unix(0, 0), End: time.Unix(200, 0)}
	row := fields{"RuleId": f.RuleID, "Direction": "out", "SrcIP": f.Source, "DstIP": f.Destination, "IpProtocol": "tcp", "DstPort": "0", "MemberUid": "123456", "StartTime": "0", "EndTime": "0", "RuleSource": "3", "RuleResult": "0"}
	if _, ok := matchingLog(row, target("internet"), f); !ok {
		t.Fatal("rejected explicit values")
	}
	for _, field := range []string{"DstPort", "StartTime", "EndTime"} {
		for _, v := range []string{"", "invalid", "0.0"} {
			row[field] = v
			if _, ok := matchingLog(row, target("internet"), f); ok {
				t.Errorf("accepted %s=%q as zero", field, v)
			}
		}
		row[field] = "0"
	}
}

func TestTransitDiversionBindsToCollectedFirewall(t *testing.T) {
	for _, owner := range []string{"cen-fixture", "cen-other"} {
		t.Run(owner, func(t *testing.T) {
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Header.Get("x-acs-action") {
				case "DescribeTrFirewallsV2List":
					answer(t, w, fields{"TotalCount": 1, "VpcTrFirewalls": []fields{{
						"RegionNo": "cn-hangzhou", "CenId": owner, "FirewallId": "vfw-tr-fixture", "FirewallSwitchStatus": "opened",
					}}})
				case "DescribeTrFirewallV2RoutePolicyList":
					if r.FormValue("FirewallId") != "vfw-tr-fixture" || owner != "cen-fixture" {
						t.Error("queried a diversion outside the selected firewall group")
					}
					answer(t, w, fields{"TotalCount": 2, "TrFirewallRoutePolicies": []fields{
						{"TrFirewallRoutePolicyId": "route-1", "PolicyStatus": "opened"},
						{"TrFirewallRoutePolicyId": "route-2", "PolicyStatus": "closed"},
					}})
				default:
					fixture(t, w, r)
				}
			})
			s, err := c.Collect(t.Context(), target("vpc"))
			if owner != "cen-fixture" {
				if err == nil {
					t.Fatal("accepted a firewall from a different CEN")
				}
				return
			}
			if err != nil || !s.Protected || len(s.Protection) != 4 || s.Protection[1].ParentID != "cen-fixture" || s.Protection[2].ParentID != "vfw-tr-fixture" || s.Protection[3].ParentID != "vfw-tr-fixture" {
				t.Fatalf("transit ownership: %+v, err=%v", s.Protection, err)
			}
		})
	}
}
