package aliyun

import (
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	vendor "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func TestExecuteRequiresCompletePrefix(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, kind, verb, changed string
	}{
		{"create before changed anchor", "policy", "create", "policy"},
		{"same UUID update", "policy", "update", "policy"},
		{"rollback deletion", "policy", "delete", "policy"},
		{"same order move", "policy", "move", "policy"},
		{"unrelated object changed", "policy", "create", "book"},
		{"account coverage changed", "policy", "delete", "coverage"},
		{"object creation", "book", "create", "policy"},
		{"same UUID object update", "book", "update", "book"},
		{"same UUID object rollback", "book", "delete", "book"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var changed atomic.Bool
			var writes atomic.Int32
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				act := r.Header.Get("x-acs-action")
				switch act {
				case "DescribeControlPolicy":
					rule := policy("drop")
					if changed.Load() && tc.changed == "policy" {
						rule["DestPort"] = "8443"
					}
					answer(t, w, fields{"TotalCount": "1", "Policys": []fields{rule}})
				case "DescribeAddressBook":
					port := "443"
					if changed.Load() && tc.changed == "book" {
						port = "8443"
					}
					b := fields{"GroupUuid": "book-1", "GroupName": "web", "GroupType": "port", "AddressList": []string{port}, "ReferenceCount": 0}
					answer(t, w, fields{"TotalCount": "1", "Acls": []fields{b}})
				case "DescribeAssetList":
					if changed.Load() && tc.changed == "coverage" {
						answer(t, w, fields{"TotalCount": 0})
						return
					}
					fixture(t, w, r)
				default:
					if strings.HasPrefix(act, "Describe") || act == "GetCallerIdentity" {
						fixture(t, w, r)
						return
					}
					writes.Add(1)
					answer(t, w, fields{})
				}
			})
			before := baseline(t, c, "internet")
			op := vendor.Operation{Kind: tc.kind, Verb: tc.verb}
			if tc.kind == "policy" {
				op.UUID = "acl-baseline"
				if op.Verb == "create" {
					op.Before = op.UUID
				}
				if op.Verb == "update" || op.Verb == "create" {
					op.Rule = &before.Rules[0]
				}
			} else {
				op.UUID = "book-1"
				if op.Verb != "delete" {
					op.Book = &vendor.Book{Name: "web", Type: "port", Description: "reviewed", Members: []string{"443"}}
				}
			}
			if op.Verb == "create" {
				op.UUID = ""
			}
			changed.Store(true)
			_, err := c.Execute(t.Context(), before, op)
			if !errors.Is(err, ErrNotSent) || !errors.Is(err, ErrDrift) || writes.Load() != 0 {
				t.Fatalf("preflight: writes=%d error=%v", writes.Load(), err)
			}
		})
	}
}
