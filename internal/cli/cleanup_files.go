package cli

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gatework/netops/store/disk"
)

var ordinaryDeviceName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// cleanupStem preserves ordinary device names. Other names use a reserved
// prefix and a reversible encoding, including names that contain the prefix.
func cleanupStem(name string) string {
	const maxStem = 255 - len("-rollback.txt")
	if len(name) <= maxStem && ordinaryDeviceName.MatchString(name) {
		return name
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(name))
	if len(encoded) < maxStem {
		return "@" + encoded
	}
	// Each component, including the script suffix, fits the filesystem.
	parts := []string{"@"}
	for len(encoded) > maxStem {
		parts = append(parts, encoded[:maxStem])
		encoded = encoded[maxStem:]
	}
	return filepath.Join(append(parts, encoded)...)
}

type cleanupExport struct {
	owner            *review
	script, rollback string
}

// writeCleanups checks the entire selection before replacing any script.
// The directory lock also serializes separate exports on case-folding volumes.
func writeCleanups(ctx context.Context, dir string, reviews []review) (err error) {
	var exports []cleanupExport
	var paths []string
	for i := range reviews {
		r := &reviews[i]
		if r.Script == nil || len(r.Script.Commands) == 0 {
			continue
		}
		name := r.Cluster
		if len(r.Devices) > 0 {
			name = r.Devices[0].Name
		}
		stem := cleanupStem(name)
		e := cleanupExport{r, filepath.Join(dir, stem+"-cleanup.txt"), filepath.Join(dir, stem+"-rollback.txt")}
		exports = append(exports, e)
		paths = append(paths, e.script, e.rollback)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("创建 %s 失败：%w", dir, err)
	}
	if len(exports) == 0 {
		return nil
	}
	lock, err := disk.Lock(ctx, filepath.Join(dir, ".firemon-cleanup.lock"), 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err := checkCleanupNames(paths); err != nil {
		return err
	}
	for _, e := range exports {
		if err := os.MkdirAll(filepath.Dir(e.script), 0o750); err != nil {
			return err
		}
		if err := publishScript(ctx, scriptFile{e.script, commandText(e.owner.Script.Commands)},
			scriptFile{e.rollback, commandText(e.owner.Script.Rollback)}); err != nil {
			return err
		}
		e.owner.Files = append(e.owner.Files, e.script, e.rollback)
	}
	return nil
}

// Case-only aliases have the same ordinary path on a case-insensitive
// filesystem. Reject conflicting selected or existing outputs before writing.
func checkCleanupNames(paths []string) error {
	byDir := make(map[string]map[string]string)
	selected := make(map[string]bool, len(paths))
	for _, path := range paths {
		dir, name := filepath.Dir(path), filepath.Base(path)
		spellings := byDir[dir]
		if spellings == nil {
			entries, err := os.ReadDir(dir)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			spellings = make(map[string]string, len(entries))
			for _, e := range entries {
				key := strings.ToLower(e.Name())
				if prev, ok := spellings[key]; !e.Type().IsRegular() || (ok && prev != e.Name()) {
					spellings[key] = ""
				} else {
					spellings[key] = e.Name()
				}
			}
			byDir[dir] = spellings
		}
		key := strings.ToLower(name)
		if prior, found := spellings[key]; selected[path] || (found && prior != name) {
			return &usageError{fmt.Errorf("清理文件 %q 与其他输出路径冲突，请核对设备名称和输出目录", path)}
		}
		spellings[key], selected[path] = name, true
	}
	return nil
}
