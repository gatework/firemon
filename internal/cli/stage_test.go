package cli_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon/internal/cli"
)

func TestMachineIssuesIdentifyField(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"search", "--service", "443", "--json"}, {"change", "--plan", "--service", "443", "--strict", "--json"}} {
		code, raw, _ := run(t, "", args...)
		var doc struct {
			Status string
			Issues []struct{ Field, Reason, Code string }
		}
		if code != cli.ExitUsage || json.Unmarshal([]byte(raw), &doc) != nil || doc.Status != "invalid" || len(doc.Issues) != 1 || doc.Issues[0].Field != "src" || doc.Issues[0].Reason != "required" {
			t.Fatalf("arguments %v, code %d, doc %s", args, code, raw)
		}
	}
}

func TestSearchLogAndEvaluationMode(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"strict", "inferred"} {
		var stdout, diag, log bytes.Buffer
		args := []string{"search", "--device-config", paloaltoConf, "--vendor", "paloalto", "--src", "10.0.0.5", "--dst", "203.0.113.208", "--service", "udp/53", "--no-design", "--no-settings", "--json"}
		if mode == "strict" {
			args = append(args, "--strict")
		}
		code := cli.Run(t.Context(), args, cli.Deps{Getenv: func(string) string { return "" }, Environ: map[string]string{"HOME": t.TempDir()}, Stdout: &stdout, Stderr: &diag, Stdin: strings.NewReader(""), Now: time.Now, Logger: slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))})
		var doc struct {
			Result struct {
				Mode string `json:"evaluation_mode"`
			}
		}
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc.Result.Mode != mode {
			t.Fatalf("mode %s exit %d, %v, %s %s", mode, code, err, &stdout, &diag)
		}
		if strings.Contains(log.String(), "10.0.0.5") || strings.Contains(log.String(), paloaltoConf) {
			t.Fatal("sensitive command arguments logged")
		}
		events := map[string]bool{}
		var id string
		for line := range strings.Lines(log.String()) {
			var entry struct {
				ID    string `json:"operation_id"`
				Stage string
			}
			if err := json.Unmarshal([]byte(line), &entry); err != nil || entry.ID == "" || id != "" && id != entry.ID {
				t.Fatalf("unrelated stage record %s", line)
			}
			events[entry.Stage], id = true, entry.ID
		}
		if !events["load"] || !events["evaluate"] || !events["complete"] {
			t.Fatalf("missing operation diagnostics %v", events)
		}
	}
}

func TestInvalidLogLevelKeepsMachineOutput(t *testing.T) {
	t.Parallel()
	var stdout, diagnostics bytes.Buffer
	const input = "private-invalid-level"
	code := cli.Run(t.Context(), []string{"search", "--src", "10.0.0.5", "--dst", "198.51.100.20", "--service", "443", "--json"}, cli.Deps{
		Environ: map[string]string{"GATEWORK_LOG_LEVEL": input},
		Getenv:  func(string) string { return "" }, Stdin: strings.NewReader(""),
		Stdout: &stdout, Stderr: &diagnostics, Now: time.Now,
	})
	var doc struct {
		Status string
		Issues []struct{ Field string }
	}
	if code != cli.ExitUsage || json.Unmarshal(stdout.Bytes(), &doc) != nil || doc.Status != "invalid" ||
		len(doc.Issues) != 1 || doc.Issues[0].Field != "GATEWORK_LOG_LEVEL" ||
		strings.Contains(diagnostics.String()+stdout.String(), input) {
		t.Fatalf("invalid logging configuration lost the sanitized issue, exit %d", code)
	}
}
