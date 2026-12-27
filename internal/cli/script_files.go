package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gatework/netops/v2/store/disk"
)

type scriptFile struct{ path, body string }

func commandText(lines []string) string { return strings.Join(lines, "\n") + "\n" }

// publishScript publishes commands together with their rollback or report.
// The caller holds the export directory lock. The public script is withdrawn
// before changing its companion and appears again only after that file is durable.
func publishScript(ctx context.Context, script, companion scriptFile) (err error) {
	dir := filepath.Dir(script.path)
	stage, err := os.MkdirTemp(dir, ".firemon-export-")
	if err != nil {
		return err
	}
	var keepStage bool
	defer func() {
		if keepStage {
			err = fmt.Errorf("导出中断，恢复文件位于 %s：%w", stage, err)
		} else {
			_ = os.RemoveAll(stage)
		}
	}()
	next, nextCompanion := filepath.Join(stage, "script"), filepath.Join(stage, "companion")
	if _, err := disk.WriteFile(ctx, next, []byte(script.body)); err != nil {
		return err
	}
	if _, err := disk.WriteFile(ctx, nextCompanion, []byte(companion.body)); err != nil {
		return err
	}
	info, err := os.Lstat(script.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	prior := filepath.Join(stage, "previous-script")
	if info != nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("脚本输出 %s 不是普通文件", script.path)
		}
		if err := os.Rename(script.path, prior); err != nil {
			return err
		}
		keepStage = true
		if err := disk.SyncDir(dir); err != nil {
			return err
		}
	}
	if err := os.Rename(nextCompanion, companion.path); err != nil {
		if info != nil {
			restoreErr := os.Rename(prior, script.path)
			keepStage = restoreErr != nil
			return errors.Join(err, restoreErr)
		}
		return err
	}
	keepStage = true
	if err := disk.SyncDir(dir); err != nil {
		return err
	}
	if err := os.Rename(next, script.path); err != nil {
		return err
	}
	if err := disk.SyncDir(dir); err != nil {
		return err
	}
	keepStage = false
	return nil
}
