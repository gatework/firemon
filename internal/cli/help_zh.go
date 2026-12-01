package cli

import (
	"slices"

	"github.com/spf13/cobra"
)

// commandGroups arranges the commands by what operators do with them.
var commandGroups = []struct {
	group    cobra.Group
	commands []string
}{
	{cobra.Group{ID: "daily", Title: "日常：查询、设计与下发"}, []string{"search", "nat", "block", "deploy"}},
	{cobra.Group{ID: "collect", Title: "采集：配置快照与命中计数"}, []string{"collect", "snapshot", "hits", "cache"}},
	{cobra.Group{ID: "govern", Title: "治理：健康、收敛、审计与迁移"}, []string{"health", "converge", "audit", "migrate"}},
	{cobra.Group{ID: "tools", Title: "排查工具"}, []string{"parse", "predefined-service", "usage", "zones", "settings"}},
}

func groupCommands(root *cobra.Command) {
	for _, g := range commandGroups {
		root.AddGroup(&g.group)
		for _, c := range root.Commands() {
			if slices.Contains(g.commands, c.Name()) {
				c.GroupID = g.group.ID
			}
		}
	}
}
