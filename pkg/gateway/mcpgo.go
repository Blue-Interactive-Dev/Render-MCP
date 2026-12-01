package gateway

import (
	"context"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// ServerOptions returns the mcp-go options that hide tools/list entries and refuse
// tools/call per the caller's gateway permissions. With the gateway on, a request
// with no known caller sees no tools and is refused (fails closed).
func (a *Auth) ServerOptions() []server.ServerOption {
	return []server.ServerOption{
		server.WithToolFilter(a.FilterTools),
		server.WithToolHandlerMiddleware(a.ToolMiddleware),
	}
}

// FilterTools keeps the tools the caller in ctx may call.
func (a *Auth) FilterTools(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
	c := FromContext(ctx)
	if c == nil {
		if a.Enabled {
			return []mcp.Tool{}
		}
		return tools
	}
	out := make([]mcp.Tool, 0, len(tools))
	for _, t := range tools {
		a.Learn(t.Name, t.Annotations.ReadOnlyHint, t.Annotations.DestructiveHint)
		if c.Can(t.Name) {
			out = append(out, t)
		}
	}
	return out
}

// ToolMiddleware refuses tool calls the caller may not make.
func (a *Auth) ToolMiddleware(next server.ToolHandlerFunc) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		name := req.Params.Name
		c := FromContext(ctx)
		if c == nil && a.Enabled {
			return mcp.NewToolResultError("Not signed in."), nil
		}
		if c != nil && !c.Can(name) {
			return mcp.NewToolResultError(c.DeniedMessage(name)), nil
		}
		return next(ctx, req)
	}
}
