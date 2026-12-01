package cmd

import (
	"net/http"
	"os"

	"github.com/render-oss/render-mcp-server/pkg/gateway"
)

// Gateway defaults; GATEWAY_SLUG / GATEWAY_RESOURCE_NAME override them.
const (
	defaultGatewaySlug = "admin-render"
	defaultGatewayName = "Admin Render"
)

// toolLevels: read = only reads data; write = changes something but is not on the admin list;
// destructive (admin only) = creates/updates services or databases (spending, production changes),
// deploys, env vars.
var toolLevels = []gateway.LevelRule{
	// read
	{Tool: "list_workspaces", Level: "read"},
	{Tool: "select_workspace", Level: "read"}, // only picks which workspace this session looks at
	{Tool: "get_selected_workspace", Level: "read"},
	{Tool: "list_services", Level: "read"},
	{Tool: "get_service", Level: "read"},
	{Tool: "list_deploys", Level: "read"},
	{Tool: "get_deploy", Level: "read"},
	{Tool: "list_logs", Level: "read"},
	{Tool: "list_log_label_values", Level: "read"},
	{Tool: "get_metrics", Level: "read"},
	{Tool: "list_postgres_instances", Level: "read"},
	{Tool: "get_postgres", Level: "read"},
	{Tool: "query_render_postgres", Level: "read"}, // runs in a READ ONLY transaction
	{Tool: "list_key_value", Level: "read"},
	{Tool: "get_key_value", Level: "read"},
	// destructive (admin only)
	{Tool: "create_web_service", Level: "destructive"},
	{Tool: "create_static_site", Level: "destructive"},
	{Tool: "create_cron_job", Level: "destructive"},
	{Tool: "create_postgres", Level: "destructive"},
	{Tool: "create_key_value", Level: "destructive"},
	{Tool: "update_web_service", Level: "destructive"},
	{Tool: "update_static_site", Level: "destructive"},
	{Tool: "update_cron_job", Level: "destructive"},
	{Tool: "update_environment_variables", Level: "destructive"},
	{Tool: "trigger_deploy", Level: "destructive"},
	{Tool: "create_*", Level: "destructive"},
	{Tool: "update_*", Level: "destructive"},
	{Tool: "delete_*", Level: "destructive"},
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// newGatewayAuth reads GATEWAY_URL, MCP_PUBLIC_URL, GATEWAY_SLUG, GATEWAY_RESOURCE_NAME,
// LEGACY_TOKEN_WITH_GATEWAY and the old MCP_SECRET (the legacy token) from the environment.
func newGatewayAuth() (*gateway.Auth, error) {
	return gateway.New(gateway.Options{
		Slug:          envOr("GATEWAY_SLUG", defaultGatewaySlug),
		ResourceName:  envOr("GATEWAY_RESOURCE_NAME", defaultGatewayName),
		LegacyToken:   os.Getenv("MCP_SECRET"),
		LegacyHeaders: []string{"X-Webhook-Secret"},
		ToolLevels:    toolLevels,
		DefaultLevel:  "write",
	})
}

// newGatewayMux serves /mcp behind Blue MCP Gateway sign-in plus its discovery metadata.
// Every other /.well-known/* path and /register answer 404.
func newGatewayMux(mcpHandler http.Handler, gw *gateway.Auth) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/mcp", gw.Middleware(mcpHandler))
	mux.HandleFunc("/.well-known/", gateway.NotFoundHandler)
	mux.HandleFunc("/register", gateway.NotFoundHandler)
	for _, p := range gw.MetadataPaths() {
		mux.HandleFunc(p, gw.MetadataHandler)
	}
	return mux
}
