package yamlfile_test

import (
	"strings"
	"testing"

	"github.com/gatework/firemon/adapter/yamlfile"
)

func TestLegacyInventoryMigrationHint(t *testing.T) {
	t.Parallel()
	_, err := yamlfile.ParseSettings([]byte("inventory: devices.yml\n"))
	if err == nil || !strings.Contains(err.Error(), "--no-settings") {
		t.Fatal(err)
	}
	_, err = yamlfile.ParseSettings([]byte("unrecognized: devices.yml\n"))
	if err == nil || strings.Contains(err.Error(), "--no-settings") {
		t.Fatal(err)
	}
}
