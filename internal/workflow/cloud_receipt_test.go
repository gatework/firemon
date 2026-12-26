package workflow

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCloudReceiptCannotDisappearOrLoseConfirmation(t *testing.T) {
	for _, tc := range []string{"dispatch marker only", "legacy readback only", "missing confirmation"} {
		t.Run(tc, func(t *testing.T) {
			ctx := t.Context()
			root, api, p := cloudScenario(t)
			result, err := RunCloud(ctx, root, p.Digest, "apply", p.Digest, api)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, cloudResultPath(p.Digest))
			if tc != "missing confirmation" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				drop := "readback-1.json"
				if tc == "legacy readback only" {
					drop = "dispatch.json"
				}
				if err := os.Remove(filepath.Join(filepath.Dir(path), drop)); err != nil {
					t.Fatal(err)
				}
			} else {
				result.ControlPlane = "pending"
				data, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			api.live = p.Baseline
			opened := false
			_, err = RunCloudWithClient(ctx, root, p.Digest, "apply", p.Digest, func() (CloudAPI, error) {
				opened = true
				return api, nil
			})
			if err == nil || opened || api.writes != 1 {
				t.Fatalf("replayed or trusted incomplete evidence: opened %t, writes %d, err %v", opened, api.writes, err)
			}
		})
	}
}
