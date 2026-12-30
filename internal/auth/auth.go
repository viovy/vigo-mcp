package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

const (
	// ScopeRead authorizes Tier 0 read-only infrastructure/observability tools.
	ScopeRead = "vigo:read"
	// ScopePlan authorizes Tier 1 dry-run planning tools.
	ScopePlan = "vigo:plan"
	// ScopeOperate authorizes Tier 2 plan-hash-bound apply/scale mutations.
	ScopeOperate = "vigo:operate"
	// ScopeAdmin authorizes Tier 3 approval-gated destroy/failover/approval actions.
	ScopeAdmin = "vigo:admin"

	// ApprovalHeaderName is the HTTP header carrying Tier 3 signed human approval.
	ApprovalHeaderName = "X-Vigo-Approval-Token"
	// PlanHashHeaderName is the HTTP header carrying the 64-hex SHA-256 plan hash.
	PlanHashHeaderName = "X-Vigo-Plan-Hash"
	// TenantHeaderName is the HTTP header propagating the authenticated tenant ID.
	TenantHeaderName = "X-Tenant-ID"
	// IdempotencyHeaderName is the HTTP header preventing duplicate mutating calls.
	IdempotencyHeaderName = "Idempotency-Key"
	// TraceparentHeaderName is the W3C distributed trace propagation header.
	TraceparentHeaderName = "traceparent"

	introspectPath          = "/admin/oauth2/introspect"
	maxIntrospectBodyBytes  = 64 << 10
	defaultIntrospectPeriod = 5 * time.Second
)

var (
	// ErrUnauthorized indicates missing, malformed, or inactive Bearer credentials.
	ErrUnauthorized = errors.New("unauthorized: invalid or missing bearer credential")
	// ErrForbidden indicates missing tenant claim, forbidden client reuse, or insufficient scope.
	ErrForbidden = errors.New("forbidden")
)

type ctxKey int

const (
	principalCtxKey ctxKey = iota
	traceparentCtxKey
)

// Principal represents the verified caller identity extracted from Ory Hydra.
type Principal struct {
	Subject    string
	ClientID   string
	TenantID   string
	Scopes     map[string]bool
	RawBearer  string
	StoryID    string
	JobID      string
}

// HasScope reports whether the principal grants the required OAuth2 scope.
func (p Principal) HasScope(scope string) bool {
	if scope == "" {
		return true
	}
	return p.Scopes[scope] || p.Scopes[ScopeAdmin]
}

// WithPrincipal attaches a verified Principal to the context.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey, p)
}

// PrincipalFromContext retrieves the verified Principal from context.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalCtxKey).(Principal)
	return p, ok
}

// WithTraceparent attaches a W3C traceparent value to the context.
func WithTraceparent(ctx context.Context, tp string) context.Context {
	return context.WithValue(ctx, traceparentCtxKey, strings.TrimSpace(tp))
}

// TraceparentFromContext retrieves the traceparent value from context.
func TraceparentFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	tp, _ := ctx.Value(traceparentCtxKey).(string)
	return tp
}

// RequireScope fails closed when the principal does not carry the required scope.
func RequireScope(p Principal, scope string) error {
	if strings.TrimSpace(p.TenantID) == "" {
		return fmt.Errorf("%w: missing tenant_id claim", ErrForbidden)
	}
	if !p.HasScope(scope) {
		return fmt.Errorf("%w: missing required scope %q", ErrForbidden, scope)
	}
	return nil
}

// IsForbiddenClientID enforces strict auth segregation against iazio-mcp credentials.
func IsForbiddenClientID(clientID string) bool {
	lower := strings.ToLower(strings.TrimSpace(clientID))
	return strings.HasPrefix(lower, "iazio-mcp")
}

// Introspector verifies Bearer credentials and returns a Principal.
type Introspector interface {
	Introspect(ctx context.Context, bearer string) (Principal, error)
}

// HydraIntrospector verifies Bearer credentials against Ory Hydra's admin introspect API.
type HydraIntrospector struct {
	AdminURL string
	HTTP     *http.Client
}

type hydraIntrospectResponse struct {
	Active   bool           `json:"active"`
	Sub      string         `json:"sub"`
	ClientID string         `json:"client_id"`
	Scope    string         `json:"scope"`
	TenantID string         `json:"tenant_id"`
	Ext      map[string]any `json:"ext"`
}

// Introspect validates a bearer credential via POST /admin/oauth2/introspect.
func (h *HydraIntrospector) Introspect(ctx context.Context, bearer string) (Principal, error) {
	trimmed := strings.TrimSpace(bearer)
	if trimmed == "" {
		return Principal{}, ErrUnauthorized
	}
	base := strings.TrimRight(strings.TrimSpace(h.AdminURL), "/")
	if base == "" {
		return Principal{}, fmt.Errorf("%w: hydra admin URL is not configured", ErrUnauthorized)
	}
	respBody, err := h.postIntrospect(ctx, base+introspectPath, trimmed)
	if err != nil {
		return Principal{}, err
	}
	return buildPrincipal(respBody, trimmed)
}

func (h *HydraIntrospector) postIntrospect(ctx context.Context, endpoint, bearer string) ([]byte, error) {
	form := url.Values{}
	form.Set("token", bearer)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("build introspect request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hc := h.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: defaultIntrospectPeriod}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: hydra introspect failed: %v", ErrUnauthorized, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: hydra introspect returned HTTP %d", ErrUnauthorized, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxIntrospectBodyBytes))
}

func buildPrincipal(raw []byte, bearer string) (Principal, error) {
	var parsed hydraIntrospectResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return Principal{}, fmt.Errorf("%w: invalid introspect response: %v", ErrUnauthorized, err)
	}
	if !parsed.Active {
		return Principal{}, fmt.Errorf("%w: credential is not active", ErrUnauthorized)
	}
	if IsForbiddenClientID(parsed.ClientID) {
		return Principal{}, fmt.Errorf("%w: client %q is segregated from vigo-mcp", ErrForbidden, parsed.ClientID)
	}
	tenantID := extractTenantID(parsed)
	if tenantID == "" {
		return Principal{}, fmt.Errorf("%w: missing tenant_id claim", ErrForbidden)
	}
	return Principal{
		Subject:   strings.TrimSpace(parsed.Sub),
		ClientID:  strings.TrimSpace(parsed.ClientID),
		TenantID:  tenantID,
		Scopes:    parseScopes(parsed.Scope),
		RawBearer: bearer,
		StoryID:   extractExtString(parsed.Ext, "story_id"),
		JobID:     extractExtString(parsed.Ext, "job_id"),
	}, nil
}

func extractTenantID(resp hydraIntrospectResponse) string {
	if t := strings.TrimSpace(resp.TenantID); t != "" {
		return t
	}
	return extractExtString(resp.Ext, "tenant_id")
}

func extractExtString(ext map[string]any, key string) string {
	if ext == nil {
		return ""
	}
	val, ok := ext[key]
	if !ok {
		return ""
	}
	s, ok := val.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func parseScopes(raw string) map[string]bool {
	scopes := make(map[string]bool)
	for _, s := range strings.Fields(raw) {
		scopes[s] = true
	}
	return scopes
}

// ParseBearerHeader extracts the Bearer credential from an Authorization header value.
func ParseBearerHeader(header string) (string, bool) {
	parts := strings.Fields(strings.TrimSpace(header))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

// NewM2MTokenSource constructs a client_credentials OAuth2 TokenSource for stdio mode.
func NewM2MTokenSource(ctx context.Context, tokenURL, clientID, clientSecret string, scopes []string) (oauth2.TokenSource, error) {
	if strings.TrimSpace(tokenURL) == "" {
		return nil, fmt.Errorf("OAUTH_TOKEN_URL is required for M2M client credentials")
	}
	if IsForbiddenClientID(clientID) {
		return nil, fmt.Errorf("%w: client %q is segregated from vigo-mcp", ErrForbidden, clientID)
	}
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" {
		return nil, fmt.Errorf("OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET are required")
	}
	cfg := clientcredentials.Config{
		ClientID:     strings.TrimSpace(clientID),
		ClientSecret: strings.TrimSpace(clientSecret),
		TokenURL:     strings.TrimSpace(tokenURL),
		Scopes:       scopes,
	}
	return cfg.TokenSource(ctx), nil
}
