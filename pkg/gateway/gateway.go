// Package gateway verifies Blue MCP Gateway tokens inside this MCP server.
//
// It is a Go port of the Blue MCP Gateway client libraries (blue-mcp-auth.js /
// blue_mcp_auth.py) with the same behavior:
//
//   - GATEWAY_URL unset: the gateway is off and nothing here is wired in, so the
//     server keeps its existing MCP_SECRET gate exactly as before.
//   - GATEWAY_URL set (MCP_PUBLIC_URL then required): /mcp needs a gateway-issued
//     RS256 bearer token (verified against GATEWAY_URL/jwks.json, issuer
//     GATEWAY_URL/m/<slug>, audience MCP_PUBLIC_URL, claim mcp == slug). The old
//     MCP_SECRET does nothing unless LEGACY_TOKEN_WITH_GATEWAY=true (rollback switch).
//   - tools/list shows only the tools the person's level allows; tools/call
//     refuses the rest. Levels: read < write < destructive.
package gateway

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Levels, lowest to highest.
var levels = []string{"read", "write", "destructive"}

func rank(level string) int {
	for i, l := range levels {
		if l == level {
			return i
		}
	}
	return -1
}

// LevelRule maps an exact tool name or a glob pattern ("delete_*") to a level.
type LevelRule struct {
	Tool  string
	Level string
}

// Options configures an Auth. Empty fields fall back to the environment.
type Options struct {
	Slug         string
	ResourceName string
	GatewayURL   *string // nil = env GATEWAY_URL
	ResourceURL  string  // "" = env MCP_PUBLIC_URL
	LegacyToken  string  // the old shared secret (only honoured when the gateway is off, or with the rollback switch)
	// LegacyHeaders are extra request headers that may carry the legacy secret.
	LegacyHeaders          []string
	AllowLegacyWithGateway *bool // nil = env LEGACY_TOKEN_WITH_GATEWAY == "true"
	ToolLevels             []LevelRule
	DefaultLevel           string // default "write"
	Leeway                 time.Duration
	JWKS                   []byte // static JWKS (tests); nil = fetch GATEWAY_URL/jwks.json
	HTTPClient             *http.Client
}

// AuthError is an authentication failure with the HTTP response to send.
type AuthError struct {
	Status          int
	Code            string
	Description     string
	WWWAuthenticate string
}

func (e *AuthError) Error() string { return e.Description }

// Write sends the error as a JSON response.
func (e *AuthError) Write(w http.ResponseWriter) {
	if e.WWWAuthenticate != "" {
		w.Header().Set("WWW-Authenticate", e.WWWAuthenticate)
	}
	writeJSON(w, e.Status, map[string]string{"error": e.Code, "error_description": e.Description})
}

type perm struct {
	Tools string `json:"tools"`
	Level string `json:"level"`
	re    *regexp.Regexp
}

// Context is the signed-in caller.
type Context struct {
	auth       *Auth
	Via        string // "gateway", "legacy" or "disabled"
	Claims     map[string]any
	Email      string
	Name       string
	Company    string
	Role       string
	perms      []perm
	FullAccess bool
}

// Can reports whether the caller may use tool at its configured level.
func (c *Context) Can(tool string) bool {
	if c.FullAccess {
		return true
	}
	need := rank(c.auth.LevelOf(tool))
	for _, p := range c.perms {
		if p.re.MatchString(tool) && rank(p.Level) >= need {
			return true
		}
	}
	return false
}

// DeniedMessage is the text returned when a tool call is refused.
func (c *Context) DeniedMessage(tool string) string {
	who := c.Email
	if who == "" {
		who = "You"
	}
	return fmt.Sprintf("%s doesn't have %s access to '%s' on %s. Ask a super admin to grant it.",
		who, c.auth.LevelOf(tool), tool, c.auth.Slug)
}

// Auth verifies gateway tokens for one MCP.
type Auth struct {
	Slug          string
	ResourceName  string
	GatewayURL    string
	ResourceURL   string
	Enabled       bool
	legacyToken   string
	legacyHeaders []string
	exact         map[string]string
	patterns      []patternRule
	defaultLevel  string
	leeway        time.Duration
	staticJWKS    []byte
	client        *http.Client
	metadataPaths []string

	mu      sync.Mutex
	learned map[string]string
	keys    map[string]*rsa.PublicKey
	keysAt  time.Time
}

type patternRule struct {
	re    *regexp.Regexp
	level string
}

func globToRegexp(glob string) *regexp.Regexp {
	q := regexp.QuoteMeta(glob)
	q = strings.ReplaceAll(q, `\*`, ".*")
	q = strings.ReplaceAll(q, `\?`, ".")
	return regexp.MustCompile("^" + q + "$")
}

// New builds an Auth. It returns an error when GATEWAY_URL is set without MCP_PUBLIC_URL.
func New(o Options) (*Auth, error) {
	if o.Slug == "" {
		return nil, errors.New("gateway: slug is required")
	}
	gw := os.Getenv("GATEWAY_URL")
	if o.GatewayURL != nil {
		gw = *o.GatewayURL
	}
	res := o.ResourceURL
	if res == "" {
		res = os.Getenv("MCP_PUBLIC_URL")
	}
	gw = strings.TrimRight(strings.TrimSpace(gw), "/")
	res = strings.TrimRight(strings.TrimSpace(res), "/")
	legacyWithGateway := os.Getenv("LEGACY_TOKEN_WITH_GATEWAY") == "true"
	if o.AllowLegacyWithGateway != nil {
		legacyWithGateway = *o.AllowLegacyWithGateway
	}
	legacy := o.LegacyToken
	// With the gateway on, the old static secret is ignored: everyone signs in.
	if gw != "" && !legacyWithGateway {
		legacy = ""
	}
	a := &Auth{
		Slug: o.Slug, ResourceName: o.ResourceName, GatewayURL: gw, ResourceURL: res, Enabled: gw != "",
		legacyToken: legacy, exact: map[string]string{}, defaultLevel: o.DefaultLevel,
		leeway: o.Leeway, staticJWKS: o.JWKS, client: o.HTTPClient, learned: map[string]string{},
	}
	if a.ResourceName == "" {
		a.ResourceName = a.Slug
	}
	if a.defaultLevel == "" {
		a.defaultLevel = "write"
	}
	if a.leeway == 0 {
		a.leeway = 30 * time.Second
	}
	if a.client == nil {
		a.client = &http.Client{Timeout: 10 * time.Second}
	}
	a.legacyHeaders = append([]string{"X-Auth-Token", "X-Mcp-Token"}, o.LegacyHeaders...)
	for _, r := range o.ToolLevels {
		if rank(r.Level) < 0 {
			return nil, fmt.Errorf("gateway: unknown level %q for %q", r.Level, r.Tool)
		}
		if strings.ContainsAny(r.Tool, "*?") {
			a.patterns = append(a.patterns, patternRule{globToRegexp(r.Tool), r.Level})
		} else {
			a.exact[r.Tool] = r.Level
		}
	}
	if !a.Enabled {
		if a.legacyToken != "" {
			log.Print("[gateway] GATEWAY_URL is not set: legacy token gate only")
		} else {
			log.Print("[gateway] GATEWAY_URL is not set: NO AUTH GATE")
		}
		return a, nil
	}
	if a.ResourceURL == "" {
		return nil, errors.New("MCP_PUBLIC_URL (resource URL) is required when GATEWAY_URL is set")
	}
	u, err := url.Parse(a.ResourceURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("MCP_PUBLIC_URL is not a valid URL: %q", a.ResourceURL)
	}
	base := "/.well-known/oauth-protected-resource"
	a.metadataPaths = []string{base}
	if p := strings.TrimRight(u.Path, "/"); p != "" {
		a.metadataPaths = append(a.metadataPaths, base+p)
	}
	return a, nil
}

// Issuer is the gateway issuer for this MCP.
func (a *Auth) Issuer() string { return a.GatewayURL + "/m/" + a.Slug }

// MetadataPaths are the request paths that serve the protected-resource metadata.
func (a *Auth) MetadataPaths() []string { return append([]string(nil), a.metadataPaths...) }

// ProtectedResourceMetadata is the RFC 9728 document.
func (a *Auth) ProtectedResourceMetadata() map[string]any {
	return map[string]any{
		"resource":                 a.ResourceURL,
		"authorization_servers":    []string{a.Issuer()},
		"bearer_methods_supported": []string{"header"},
		"resource_name":            a.ResourceName,
	}
}

// WWWAuthenticate builds the challenge header value.
func (a *Auth) WWWAuthenticate(errCode, description string) string {
	u, _ := url.Parse(a.ResourceURL)
	v := fmt.Sprintf(`Bearer resource_metadata="%s://%s%s"`, u.Scheme, u.Host, a.metadataPaths[len(a.metadataPaths)-1])
	if errCode != "" {
		v += fmt.Sprintf(`, error="%s"`, errCode)
	}
	if description != "" {
		v += fmt.Sprintf(`, error_description="%s"`, description)
	}
	return v
}

// LevelOf returns the level needed for tool: exact name, then patterns in order,
// then the tool's MCP annotations, then the default level.
func (a *Auth) LevelOf(tool string) string {
	if l, ok := a.exact[tool]; ok {
		return l
	}
	for _, p := range a.patterns {
		if p.re.MatchString(tool) {
			return p.level
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if l, ok := a.learned[tool]; ok {
		return l
	}
	return a.defaultLevel
}

// Learn records a tool's level from its annotations (readOnlyHint / destructiveHint).
func (a *Auth) Learn(name string, readOnly, destructive *bool) {
	if name == "" {
		return
	}
	if _, ok := a.exact[name]; ok {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if destructive != nil && *destructive {
		a.learned[name] = "destructive"
	} else if readOnly != nil && *readOnly {
		a.learned[name] = "read"
	}
}

// ------------------------------------------------------------------ verification

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (a *Auth) loadKeys(force bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	age := time.Since(a.keysAt)
	if len(a.keys) > 0 && !force && age < 10*time.Minute {
		return nil
	}
	if force && age < 30*time.Second {
		return nil // unknown kid: refetch at most every 30s
	}
	raw := a.staticJWKS
	if raw == nil {
		resp, err := a.client.Get(a.GatewayURL + "/jwks.json")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET jwks.json: %s", resp.Status)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return err
		}
		raw = body
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	a.keys = keys
	a.keysAt = time.Now()
	return nil
}

func (a *Auth) key(kid string) *rsa.PublicKey {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.keys[kid]
}

// Verify checks a gateway token and returns its claims.
func (a *Auth) Verify(token string) (map[string]any, *AuthError) {
	bad := func(d string) *AuthError {
		return &AuthError{401, "invalid_token", d, a.WWWAuthenticate("invalid_token", d)}
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, bad("Malformed token")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	var claims map[string]any
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	cb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &header) != nil || json.Unmarshal(cb, &claims) != nil {
		return nil, bad("Malformed token")
	}
	if header.Alg != "RS256" {
		return nil, bad("Unsupported algorithm")
	}
	if err := a.loadKeys(false); err != nil {
		log.Printf("[gateway] loading JWKS: %v", err)
	}
	key := a.key(header.Kid)
	if key == nil {
		if err := a.loadKeys(true); err != nil {
			log.Printf("[gateway] loading JWKS: %v", err)
		}
		key = a.key(header.Kid)
	}
	if key == nil {
		return nil, bad("Unknown signing key")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) != nil {
		return nil, bad("Bad signature")
	}
	exp, ok := claims["exp"].(float64)
	if !ok || time.Unix(int64(exp), 0).Add(a.leeway).Before(time.Now()) {
		return nil, bad("Token expired")
	}
	if iss, _ := claims["iss"].(string); iss != a.Issuer() {
		return nil, bad("Wrong issuer")
	}
	audOK := false
	switch aud := claims["aud"].(type) {
	case string:
		audOK = aud == a.ResourceURL
	case []any:
		for _, v := range aud {
			if s, _ := v.(string); s == a.ResourceURL {
				audOK = true
			}
		}
	}
	if !audOK {
		return nil, bad("Wrong audience")
	}
	if m, _ := claims["mcp"].(string); m != a.Slug {
		return nil, bad("Token is for a different MCP")
	}
	return claims, nil
}

func (a *Auth) makeContext(claims map[string]any, via string) *Context {
	str := func(k string) string { s, _ := claims[k].(string); return s }
	c := &Context{auth: a, Via: via, Claims: claims, Email: str("email"), Name: str("name"),
		Company: str("company"), Role: str("role"), FullAccess: via == "legacy" || via == "disabled"}
	if ps, ok := claims["perms"].([]any); ok {
		for _, p := range ps {
			m, _ := p.(map[string]any)
			tools, _ := m["tools"].(string)
			level, _ := m["level"].(string)
			if tools != "" {
				c.perms = append(c.perms, perm{Tools: tools, Level: level, re: globToRegexp(tools)})
			}
		}
	}
	return c
}

func safeEqual(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func bearerOf(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// Authenticate identifies the caller of an HTTP request.
func (a *Auth) Authenticate(r *http.Request) (*Context, *AuthError) {
	bearer := bearerOf(r)
	if a.legacyToken != "" {
		q := r.URL.Query()
		supplied := q.Get("token")
		if supplied == "" {
			supplied = q.Get("secret")
		}
		for _, h := range a.legacyHeaders {
			if supplied == "" {
				supplied = r.Header.Get(h)
			}
		}
		if supplied == "" {
			supplied = bearer
		}
		if supplied != "" && safeEqual(supplied, a.legacyToken) {
			return a.makeContext(map[string]any{}, "legacy"), nil
		}
	}
	if !a.Enabled {
		if a.legacyToken != "" {
			return nil, &AuthError{401, "unauthorized", "Missing or wrong token", ""}
		}
		return a.makeContext(map[string]any{}, "disabled"), nil
	}
	if bearer == "" {
		return nil, &AuthError{401, "invalid_token", "Sign in required", a.WWWAuthenticate("", "")}
	}
	claims, err := a.Verify(bearer)
	if err != nil {
		return nil, err
	}
	return a.makeContext(claims, "gateway"), nil
}

// ------------------------------------------------------------------ HTTP integration

type ctxKey struct{}

// FromContext returns the caller stored by Middleware, or nil.
func FromContext(ctx context.Context) *Context {
	c, _ := ctx.Value(ctxKey{}).(*Context)
	return c
}

// WithCaller stores a caller in ctx (used by Middleware and tests).
func WithCaller(ctx context.Context, c *Context) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// Middleware requires sign-in before next and makes the caller available via FromContext.
// After gateway sign-in the Authorization header (the gateway token) is removed so it is
// never forwarded downstream as an API credential.
func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		c, err := a.Authenticate(r)
		if err != nil {
			log.Printf("[gateway] %s %d: %s", a.Slug, err.Status, err.Description)
			err.Write(w)
			return
		}
		if c.Via == "gateway" || (c.Via == "legacy" && bearerOf(r) != "" && safeEqual(bearerOf(r), a.legacyToken)) {
			r = r.Clone(r.Context())
			r.Header.Del("Authorization")
		}
		if c.Email != "" {
			log.Printf("[gateway] %s: auth OK via %s (%s)", a.Slug, c.Via, c.Email)
		}
		next.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), c)))
	})
}

// MetadataHandler serves the protected-resource metadata document.
func (a *Auth) MetadataHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, a.ProtectedResourceMetadata())
}

// NotFoundHandler answers other /.well-known/* and /register with a JSON 404.
func NotFoundHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	raw, _ := json.Marshal(body)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
