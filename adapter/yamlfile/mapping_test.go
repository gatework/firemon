package yamlfile_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/netops/v2/bootstrap"
)

func TestMappingStrictDocument(t *testing.T) {
	t.Parallel()
	for _, input := range []string{"interfaces: {a: ''}", "interfaces: {a: null}", "interfaces: {a: b}\n---\ninterfaces: {a: c}", "interfaces: {a: b, a: c}", "unknown: field"} {
		if _, err := yamlfile.ParseMapping([]byte(input)); err == nil {
			t.Errorf("accepted invalid mapping %q", input)
		}
	}
}

func TestConfigurationReadLimit(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "example.yml")
	if err := os.WriteFile(path, make([]byte, bootstrap.MaxFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	_, a := yamlfile.Load(t.Context(), path)
	_, b := yamlfile.LoadMapping(t.Context(), path)
	_, c := yamlfile.LoadSettings(t.Context(), path)
	for _, err := range []error{a, b, c} {
		if !errors.Is(err, bootstrap.ErrConfig) {
			t.Errorf("expected configuration size limit, got %v", err)
		}
	}
}
