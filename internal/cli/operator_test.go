package cli

import (
	"testing"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/yamlfile"
)

func TestOperatorReadbackScope(t *testing.T) {
	t.Parallel()
	o := &options{deps: &Deps{operatorEnvironment: "lab"}, inventoryFile: "../../testdata/cloudfw/topology.yaml"}
	for _, s := range []string{"", "another"} {
		var plan filestore.StoredPlan
		plan.Environment = s
		if err := o.changeCredentials(nil, &plan); err == nil {
			t.Fatalf("accepted physical deployment from %q", s)
		}
	}
	config, err := yamlfile.Load(t.Context(), o.inventoryFile)
	if err != nil {
		t.Fatal(err)
	}
	target := config.CloudTargets[0]
	if err := o.checkOperatorTarget(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	target.AccountID = "0000000000000000"
	if err := o.checkOperatorTarget(t.Context(), target); err == nil {
		t.Fatal("accepted changed cloud account under known target id")
	}
	if s := o.operatorSettings(yamlfile.Settings{Environment: "another", Topology: "foreign.yml"}); s.Topology != "" || o.read.Environment != "lab" {
		t.Fatal("foreign topology accepted")
	}
}
