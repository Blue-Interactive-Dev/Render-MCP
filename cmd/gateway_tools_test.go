package cmd

import (
	"github.com/mark3labs/mcp-go/server"
	"github.com/render-oss/render-mcp-server/pkg/client"
	"github.com/render-oss/render-mcp-server/pkg/deploy"
	"github.com/render-oss/render-mcp-server/pkg/keyvalue"
	"github.com/render-oss/render-mcp-server/pkg/logs"
	"github.com/render-oss/render-mcp-server/pkg/metrics"
	"github.com/render-oss/render-mcp-server/pkg/owner"
	"github.com/render-oss/render-mcp-server/pkg/postgres"
	"github.com/render-oss/render-mcp-server/pkg/service"
)

func registeredToolNames() []string {
	var c *client.ClientWithResponses
	var all []server.ServerTool
	for _, ts := range [][]server.ServerTool{owner.Tools(c), service.Tools(c), deploy.Tools(c), postgres.Tools(c),
		keyvalue.Tools(c), logs.Tools(c), metrics.Tools(c)} {
		all = append(all, ts...)
	}
	names := make([]string, 0, len(all))
	for _, t := range all {
		names = append(names, t.Tool.Name)
	}
	return names
}
