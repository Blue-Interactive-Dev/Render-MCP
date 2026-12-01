package cmd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/render-oss/render-mcp-server/pkg/gateway"
	"github.com/render-oss/render-mcp-server/pkg/oauth"
	"github.com/stretchr/testify/require"
)

const (
	testGateway  = "https://gateway.test"
	testResource = "https://render-mcp.test/mcp"
	testSecret   = "old-shared-secret"
)

type testSigner struct {
	key *rsa.PrivateKey
	kid string
}

func newSigner(t *testing.T) *testSigner {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return &testSigner{key: k, kid: "test-kid"}
}

func (s *testSigner) jwks() []byte {
	b := func(x []byte) string { return base64.RawURLEncoding.EncodeToString(x) }
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": s.kid, "alg": "RS256", "use": "sig",
		"n": b(s.key.N.Bytes()), "e": b(big.NewInt(int64(s.key.E)).Bytes()),
	}}})
	return raw
}

func (s *testSigner) token(t *testing.T, claims map[string]any) string {
	enc := func(v any) string { raw, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(raw) }
	base := map[string]any{
		"iss": testGateway + "/m/admin-render", "aud": testResource, "mcp": "admin-render",
		"email": "pat@example.com", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	}
	for k, v := range claims {
		base[k] = v
	}
	signing := enc(map[string]string{"alg": "RS256", "typ": "JWT", "kid": s.kid}) + "." + enc(base)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// gatewayEnv sets the env the way Railway would once the gateway is switched on.
func gatewayEnv(t *testing.T) {
	t.Setenv("GATEWAY_URL", testGateway)
	t.Setenv("MCP_PUBLIC_URL", testResource)
	t.Setenv("MCP_SECRET", testSecret)
	t.Setenv("GATEWAY_SLUG", "")
	t.Setenv("LEGACY_TOKEN_WITH_GATEWAY", "")
}

// testServer runs the real mux + mcp-go streamable server with a few real tool names.
// sawAuth records the Authorization header the MCP handler saw.
func testServer(t *testing.T, gw *gateway.Auth, sawAuth *string) *httptest.Server {
	opts := []server.ServerOption{}
	if gw.Enabled {
		opts = append(opts, gw.ServerOptions()...)
	}
	s := server.NewMCPServer("render-mcp-test", "test", opts...)
	ok := func(_ context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("ran"), nil
	}
	for _, name := range []string{"list_services", "get_service", "select_workspace", "trigger_deploy", "update_environment_variables", "create_web_service"} {
		s.AddTool(mcp.NewTool(name), ok)
	}
	streamable := server.NewStreamableHTTPServer(s)
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sawAuth != nil {
			*sawAuth = r.Header.Get("Authorization")
		}
		streamable.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(newHTTPMux(inner, oauth.Config{}, "", gw))
	t.Cleanup(srv.Close)
	return srv
}

type rpcClient struct {
	t       *testing.T
	url     string
	headers map[string]string
	session string
}

func (c *rpcClient) post(method string, params any) (*http.Response, map[string]any) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(c.t, err)
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp, out
}

func (c *rpcClient) init() {
	resp, out := c.post("initialize", map[string]any{
		"protocolVersion": "2025-03-26", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "test", "version": "1"},
	})
	require.Equal(c.t, http.StatusOK, resp.StatusCode, out)
	c.session = resp.Header.Get("Mcp-Session-Id")
}

func (c *rpcClient) toolNames() []string {
	resp, out := c.post("tools/list", map[string]any{})
	require.Equal(c.t, http.StatusOK, resp.StatusCode)
	names := []string{}
	for _, t := range out["result"].(map[string]any)["tools"].([]any) {
		names = append(names, t.(map[string]any)["name"].(string))
	}
	sort.Strings(names)
	return names
}

func (c *rpcClient) call(name string) (bool, string) {
	_, out := c.post("tools/call", map[string]any{"name": name, "arguments": map[string]any{}})
	res := out["result"].(map[string]any)
	isErr, _ := res["isError"].(bool)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	return isErr, text
}

func TestGateway_SignInRequired(t *testing.T) {
	gatewayEnv(t)
	signer := newSigner(t)
	gw, err := newGatewayAuthWithJWKS(signer.jwks())
	require.NoError(t, err)
	srv := testServer(t, gw, nil)

	// No sign-in: 401 with the discovery challenge.
	resp, out := (&rpcClient{t: t, url: srv.URL + "/mcp"}).post("initialize", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, `Bearer resource_metadata="https://render-mcp.test/.well-known/oauth-protected-resource/mcp"`,
		resp.Header.Get("WWW-Authenticate"))
	require.Equal(t, "invalid_token", out["error"])

	// The old shared secret does nothing once the gateway is on (query, header, bearer).
	for _, c := range []*rpcClient{
		{t: t, url: srv.URL + "/mcp?token=" + testSecret},
		{t: t, url: srv.URL + "/mcp?secret=" + testSecret},
		{t: t, url: srv.URL + "/mcp", headers: map[string]string{"X-Webhook-Secret": testSecret}},
		{t: t, url: srv.URL + "/mcp", headers: map[string]string{"Authorization": "Bearer " + testSecret}},
	} {
		resp, _ := c.post("initialize", map[string]any{})
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, c.url)
	}

	// A token for another MCP is refused.
	other := signer.token(t, map[string]any{"mcp": "blue-ga4", "perms": []any{map[string]any{"tools": "*", "level": "destructive"}}})
	resp, out = (&rpcClient{t: t, url: srv.URL + "/mcp", headers: map[string]string{"Authorization": "Bearer " + other}}).post("initialize", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Equal(t, "Token is for a different MCP", out["error_description"])

	// Expired and wrongly signed tokens are refused.
	expired := signer.token(t, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()})
	resp, _ = (&rpcClient{t: t, url: srv.URL + "/mcp", headers: map[string]string{"Authorization": "Bearer " + expired}}).post("initialize", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	forged := newSigner(t).token(t, nil)
	resp, _ = (&rpcClient{t: t, url: srv.URL + "/mcp", headers: map[string]string{"Authorization": "Bearer " + forged}}).post("initialize", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestGateway_Discovery(t *testing.T) {
	gatewayEnv(t)
	gw, err := newGatewayAuthWithJWKS(newSigner(t).jwks())
	require.NoError(t, err)
	srv := testServer(t, gw, nil)

	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		resp, err := http.Get(srv.URL + p)
		require.NoError(t, err)
		var meta map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&meta))
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode, p)
		require.Equal(t, testResource, meta["resource"])
		require.Equal(t, []any{testGateway + "/m/admin-render"}, meta["authorization_servers"])
		require.Equal(t, "Admin Render", meta["resource_name"])
	}
	for _, p := range []string{"/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/register"} {
		resp, err := http.Get(srv.URL + p)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode, p)
	}
}

func TestGateway_ToolLevels(t *testing.T) {
	gatewayEnv(t)
	signer := newSigner(t)
	gw, err := newGatewayAuthWithJWKS(signer.jwks())
	require.NoError(t, err)
	var sawAuth string
	srv := testServer(t, gw, &sawAuth)

	reader := &rpcClient{t: t, url: srv.URL + "/mcp", headers: map[string]string{
		"Authorization": "Bearer " + signer.token(t, map[string]any{"perms": []any{map[string]any{"tools": "*", "level": "read"}}}),
	}}
	reader.init()
	require.Empty(t, sawAuth, "the gateway token must not reach the Render API client")
	require.Equal(t, []string{"get_service", "list_services", "select_workspace"}, reader.toolNames())
	isErr, text := reader.call("list_services")
	require.False(t, isErr)
	require.Equal(t, "ran", text)
	for _, name := range []string{"trigger_deploy", "update_environment_variables", "create_web_service"} {
		isErr, text = reader.call(name)
		require.True(t, isErr, name)
		require.Contains(t, text, "doesn't have destructive access")
	}

	admin := &rpcClient{t: t, url: srv.URL + "/mcp", headers: map[string]string{
		"Authorization": "Bearer " + signer.token(t, map[string]any{"perms": []any{map[string]any{"tools": "*", "level": "destructive"}}}),
	}}
	admin.init()
	require.Len(t, admin.toolNames(), 6)
	isErr, _ = admin.call("trigger_deploy")
	require.False(t, isErr)
}

func TestGateway_RollbackSwitchAcceptsOldSecret(t *testing.T) {
	gatewayEnv(t)
	t.Setenv("LEGACY_TOKEN_WITH_GATEWAY", "true")
	gw, err := newGatewayAuthWithJWKS(newSigner(t).jwks())
	require.NoError(t, err)
	srv := testServer(t, gw, nil)
	c := &rpcClient{t: t, url: srv.URL + "/mcp?token=" + testSecret}
	c.init()
	require.Len(t, c.toolNames(), 6)
}

func TestGateway_OffKeepsOldSecretGate(t *testing.T) {
	t.Setenv("GATEWAY_URL", "")
	t.Setenv("MCP_PUBLIC_URL", "")
	t.Setenv("MCP_SECRET", testSecret)
	gw, err := newGatewayAuth()
	require.NoError(t, err)
	require.False(t, gw.Enabled)
	srv := testServer(t, gw, nil)

	resp, _ := (&rpcClient{t: t, url: srv.URL + "/mcp"}).post("initialize", map[string]any{})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Empty(t, resp.Header.Get("WWW-Authenticate"))

	for _, c := range []*rpcClient{
		{t: t, url: srv.URL + "/mcp?token=" + testSecret},
		{t: t, url: srv.URL + "/mcp", headers: map[string]string{"X-Webhook-Secret": testSecret}},
	} {
		c.init()
		require.Len(t, c.toolNames(), 6)
	}

	resp2, err := http.Get(srv.URL + "/.well-known/oauth-protected-resource")
	require.NoError(t, err)
	resp2.Body.Close()
	require.Equal(t, http.StatusNotFound, resp2.StatusCode)
}

func TestGateway_RequiresPublicURL(t *testing.T) {
	t.Setenv("GATEWAY_URL", testGateway)
	t.Setenv("MCP_PUBLIC_URL", "")
	_, err := newGatewayAuth()
	require.Error(t, err)
}

func TestGateway_EveryToolHasALevel(t *testing.T) {
	gw, err := gateway.New(gateway.Options{Slug: "x", GatewayURL: new(string), ToolLevels: toolLevels})
	require.NoError(t, err)
	for _, name := range []string{"create_cron_job", "create_key_value", "create_postgres", "create_static_site",
		"create_web_service", "trigger_deploy", "update_cron_job", "update_environment_variables",
		"update_static_site", "update_web_service"} {
		require.Equal(t, "destructive", gw.LevelOf(name), name)
	}
	for _, name := range []string{"get_deploy", "get_key_value", "get_metrics", "get_postgres", "get_selected_workspace",
		"get_service", "list_deploys", "list_key_value", "list_log_label_values", "list_logs",
		"list_postgres_instances", "list_services", "list_workspaces", "query_render_postgres", "select_workspace"} {
		require.Equal(t, "read", gw.LevelOf(name), name)
	}
}

func newGatewayAuthWithJWKS(jwks []byte) (*gateway.Auth, error) {
	return gateway.New(gateway.Options{
		Slug:          envOr("GATEWAY_SLUG", defaultGatewaySlug),
		ResourceName:  envOr("GATEWAY_RESOURCE_NAME", defaultGatewayName),
		LegacyToken:   testSecret,
		LegacyHeaders: []string{"X-Webhook-Secret"},
		ToolLevels:    toolLevels,
		JWKS:          jwks,
	})
}

// Every tool the server registers has an explicit level (no silent fall-through to the default).
func TestGateway_AllRegisteredToolsClassified(t *testing.T) {
	exact := map[string]bool{}
	for _, r := range toolLevels {
		exact[r.Tool] = true
	}
	names := registeredToolNames()
	require.Len(t, names, 25)
	for _, name := range names {
		require.True(t, exact[name], "tool %q has no explicit gateway level in cmd/gateway.go", name)
	}
}
