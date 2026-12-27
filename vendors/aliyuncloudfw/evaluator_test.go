package aliyuncloudfw_test

import (
	"context"
	"errors"
	"testing"

	"github.com/gatework/firemon/traffic"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func TestEvaluatorBindsPolicyAndCoverage(t *testing.T) {
	t.Parallel()
	s := baseline()
	eval := cloud.NewEvaluator(s)
	s.Protection[0].Status = "closed"
	s.Rules[0].Action = "accept"
	before, err := eval.Query(t.Context(), web(), nil)
	if err != nil || before.Verdict != "denied" {
		t.Fatalf("bound result %v, %v", before, err)
	}
	after, err := cloud.Query(s, web())
	if err != nil || after.Verdict != "indeterminate" {
		t.Fatalf("new result %v, %v", after, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err = eval.Query(ctx, web(), func(string, traffic.Region) { cancel() })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled evaluation returned %v", err)
	}
	if _, err := cloud.DesignContext(ctx, baseline(), web()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled design returned %v", err)
	}
	if err := cloud.VerifyContext(ctx, s, cloud.Script{Target: s.Target}, web()); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled proof returned %v", err)
	}
}
