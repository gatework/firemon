package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	nbootstrap "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/disk"
)

// latestNetOpsBackup reads one terminal backup attempt, including a failed
// one. A runtime collection never supplies firewall policies.
func latestNetOpsBackup(ctx context.Context, layout nbootstrap.Env) (string, error) {
	layout.App = "netops"
	if layout.Managed() {
		batches := layout.Paths("").Batches()
		if err := layout.CheckPath(batches); err != nil {
			return "", err
		}
		// The reader selects the latest completed backup attempt, even if
		// it failed. A stale latest link must never mask that outcome.
		batch, err := backup.LatestAttempt(ctx, batches)
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		return batch, err
	}
	root := layout.CollectionDir()
	if root == "" {
		return "", nil
	}
	if _, err := os.Lstat(root); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		if layout.Environ["GATEWORK_COLLECTIONS_DIR"] != "" || layout.Environ["GATEWORK_ENVIRONMENT"] != "" {
			return "", nil
		}
		// Earlier standalone NetOps releases stored their published runs here.
		root = filepath.Join(layout.DataRoot(), "netops")
	}
	link := filepath.Join(store.LatestDir(root), "backup")
	published, err := filepath.EvalSymlinks(link)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err != nil {
		if _, statErr := os.Lstat(link); statErr == nil {
			return "", fmt.Errorf("NetOps 配置备份链接失效：%w", err)
		}
	}
	runs := filepath.Join(root, "runs")
	if published != "" && filepath.Dir(published) == filepath.Join(layout.DataDir(), "runs") {
		runs = filepath.Dir(published)
	}
	batch, err := latestConfigurationAttempt(ctx, runs)
	if err != nil {
		return "", err
	}
	if published != "" && (batch == "" || filepath.Base(published) > filepath.Base(batch)) {
		batch = published
	}
	return batch, nil
}

func latestConfigurationAttempt(ctx context.Context, runs string) (string, error) {
	modern, err := backup.LatestAttempt(ctx, runs)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	// Older NetOps runs have report.json in place of plan/summary. Check
	// the operation here; backup.Open verifies the chosen report and its receipts.
	path, err := store.LatestBatch(runs, func(dir string) (bool, error) {
		if dir == modern {
			return true, nil
		}
		if _, err := os.Lstat(filepath.Join(dir, "summary.json")); !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
		body, _, err := disk.ReadFile(ctx, filepath.Join(dir, "report.json"), 64<<20)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		var header struct{ Result struct{ Operation string } }
		if err := json.Unmarshal(body, &header); err != nil {
			return false, fmt.Errorf("读取 NetOps 备份报告：%w", err)
		}
		op := header.Result.Operation
		return op == "backup.run" || op == "collect.configuration", nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return path, err
}
