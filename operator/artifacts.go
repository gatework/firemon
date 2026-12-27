package operator

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"

	"github.com/gatework/netops/v2/store/artifact"
)

func stageOrderPlans(ctx context.Context, files *artifact.Workspace, ref, stagedPath string) error {
	body, err := os.ReadFile(stagedPath)
	if err != nil {
		return err
	}
	var order struct {
		Members []struct {
			File string `json:"plan_file"`
		}
	}
	if err = json.Unmarshal(body, &order); err != nil {
		return err
	}
	for _, member := range order.Members {
		if member.File == "" {
			continue
		}
		if !artifact.ValidRef(member.File) || path.Base(member.File) != member.File {
			return errors.New("invalid order member file")
		}
		if _, err = files.Stage(ctx, path.Join(path.Dir(ref), member.File), artifact.FileOnly); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
