package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon/internal/cli"
	ncli "github.com/gatework/netops/v2/cli"
)

func TestMachineHelpWithoutSettings(t *testing.T) {
	t.Parallel()
	root := filepath.Join(t.TempDir(), "missing")
	for _, tc := range []struct {
		args          []string
		command, flag string
	}{
		{[]string{"--help", "--json"}, "firemon", "json"},
		{[]string{"collect", "--help", "--json"}, "firemon collect", "select"},
		{[]string{"collect", "--format=json", "-h"}, "firemon collect", "select"},
		{[]string{"--format", "json", "collect", "--help"}, "firemon collect", "select"},
		{[]string{"help", "collect", "--json"}, "firemon collect", "select"},
		{[]string{"settings", "--show", "--help", "--format=json"}, "firemon settings", "json"},
	} {
		code, out, diag := runEnv(t, map[string]string{"GATEWORK_HOME": root}, "", tc.args...)
		var doc struct {
			Status, Operation string
			Result            struct {
				Command, Usage, Description string
				ProjectURL                  string `json:"project_url"`
				Flags                       []struct{ Name string }
			}
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || code != cli.ExitOK || diag != "" || doc.Status != "ok" || doc.Operation != "firemon.help" || doc.Result.Command != tc.command || doc.Result.Usage == "" || doc.Result.Description == "" {
			t.Fatalf("%v: code=%d err=%v command=%q operation=%q diag=%q out=%.260s", tc.args, code, err, doc.Result.Command, doc.Operation, diag, out)
		}
		if doc.Result.ProjectURL != ncli.ProjectURL {
			t.Errorf("%v: project_url = %q", tc.args, doc.Result.ProjectURL)
		}
		if !slices.ContainsFunc(doc.Result.Flags, func(f struct{ Name string }) bool { return f.Name == tc.flag }) {
			t.Errorf("%v: missing flag %q", tc.args, tc.flag)
		}
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Errorf("help initialized settings: %v", err)
	}
}

func TestActionCatalogAdvertisesSelectorConflicts(t *testing.T) {
	t.Parallel()
	var out, diag bytes.Buffer
	code := ncli.Discover(t.Context(), cli.StartupCommands(), []string{"commands", "--json"}, &out, &diag)
	var doc struct {
		Result struct {
			Commands []struct {
				Path     string
				Runnable bool
				Flags    []struct {
					Name      string
					Exclusive []string
				}
			}
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || code != cli.ExitOK {
		t.Fatalf("catalog %d %v %s", code, err, diag.String())
	}
	for _, c := range doc.Result.Commands {
		if c.Path != "firemon config" {
			continue
		}
		for _, f := range c.Flags {
			if f.Name == "objects" && c.Runnable && slices.Contains(f.Exclusive, "inspect") && !slices.Contains(f.Exclusive, "objects") {
				return
			}
		}
	}
	t.Fatal("missing runnable config or --objects/--inspect conflict")
}

func TestHelpFooter(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--help"}, {"help", "collect"}, {"nat", "--help"}, {"nat", "--help-all"}, {"settings", "--show", "--help"}} {
		code, out, diag := run(t, "", args...)
		if code != 0 || diag != "" || strings.Count(out, ncli.ProjectURL) != 1 || strings.Count(out, "firemon commands --json") != 1 {
			t.Errorf("%v: code=%d diag=%q help=%q", args, code, diag, out)
		}
	}
}
