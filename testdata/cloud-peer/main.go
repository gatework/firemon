// Command cloud-peer executes one reviewed order from the synthetic lab in
// memory, exercising the normal receipt journal without a cloud connection.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/gatework/netops/v2/bootstrap"

	"github.com/gatework/firemon/adapter/aliyun"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/internal/workflow"
	fw "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

type provider struct {
	live   fw.Snapshot
	writes int
}

func (p *provider) Collect(_ context.Context, target fw.Target) (fw.Snapshot, error) {
	if target != p.live.Target {
		return fw.Snapshot{}, errors.New("unrecognized lab target")
	}
	p.live.ObservedAt = time.Now().UTC()
	return p.live, nil
}

func (p *provider) Execute(_ context.Context, expected fw.Snapshot, op fw.Operation) (aliyun.Receipt, error) {
	ok, err := fw.Matches(expected, p.live, nil)
	if err != nil || !ok || p.writes != 0 || op.Verb != "create" {
		return aliyun.Receipt{}, aliyun.ErrNotSent
	}
	next, _, err := fw.Simulate(p.live, fw.Script{Target: expected.Target, Operations: []fw.Operation{op}})
	if err != nil {
		return aliyun.Receipt{}, err
	}
	receipt := aliyun.Receipt{RequestID: "loopback-request", UUID: "loopback-rule"}
	for i := range next.Rules {
		if next.Rules[i].UUID == "$"+op.Ref {
			next.Rules[i].UUID = receipt.UUID
		}
	}
	p.live = next
	p.writes++
	return receipt, nil
}

func exercise(home, path, digest string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var order workflow.CloudOrder
	if err = json.Unmarshal(b, &order); err != nil || order.Digest != digest || order.Intent.Source != "198.51.100.2" || order.Intent.Destination != "203.0.113.80" {
		return errors.New("unexpected lab plan")
	}
	ctx := context.Background()
	layout := bootstrap.Env{App: "firemon", Home: home, Environ: bootstrap.Environ(os.Environ())}
	if layout.DataRoot() != home || !layout.Managed() {
		return errors.New("isolated home required")
	}
	journals, err := (filestore.JournalEnvironment{Layout: layout, Name: "lab"}).Bind(ctx, "")
	if err != nil {
		return err
	}
	p := &provider{live: order.Baseline}
	result, err := workflow.RunJournalCloud(ctx, journals, digest, "apply", digest, func() (workflow.CloudAPI, error) { return p, nil })
	if err != nil {
		return err
	}
	if result.Status != "confirmed" || p.writes != 1 || len(result.Steps) != 1 || result.Steps[0].UUID != "loopback-rule" {
		return errors.New("missing synthetic write or readback")
	}
	return nil
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: cloud-peer TEMPORARY_HOME PLAN DIGEST")
		os.Exit(2)
	}
	if err := exercise(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
