package remoteserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/viovy/vigo-mcp/internal/audit"
	"github.com/viovy/vigo-mcp/internal/auth"
	mcpserver "github.com/viovy/vigo-mcp/internal/mcp"
)

type stubIntrospector struct {
	fn func(bearer string) (auth.Principal, error)
}

func (s stubIntrospector) Introspect(_ context.Context, bearer string) (auth.Principal, error) {
	return s.fn(bearer)
}

func TestHandlerProbesMetadataMetricsAndAuth(t *testing.T) {
	gw := &mcpserver.Gateway{
		Audit:            audit.NewLogger(nil),
		MaxResponseBytes: 2048,
		Metrics:          &mcpserver.Metrics{},
	}
	gw.Metrics.ToolCallsTotal.Store(5)
	gw.Metrics.ToolDenialsTotal.Store(2)
	gw.Metrics.ClampedTotal.Store(1)
	gw.Metrics.AuditErrorsTotal.Store(3)

	h := NewHandler(Config{
		BasePath:         "/vigo-mcp",
		ResourceURL:      "https://tian.go.ro/vigo-mcp",
		AuthorizationURL: "https://tian.go.ro/hydra",
		AuthEnabled:      true,
		Introspector: stubIntrospector{fn: func(bearer string) (auth.Principal, error) {
			if bearer == "forbidden" {
				return auth.Principal{}, auth.ErrForbidden
			}
			if bearer != "good" {
				return auth.Principal{}, auth.ErrUnauthorized
			}
			return auth.Principal{ClientID: "vigo-mcp-m2m", TenantID: "t1", Scopes: map[string]bool{auth.ScopeRead: true}}, nil
		}},
		Gateway: gw,
	})

	for _, path := range []string{"/healthz", "/readyz"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", path, rec.Code)
		}
	}

	mRec := httptest.NewRecorder()
	h.ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if mRec.Code != http.StatusOK ||
		!strings.Contains(mRec.Body.String(), "vigo_mcp_tool_calls_total 5") ||
		!strings.Contains(mRec.Body.String(), "vigo_mcp_audit_errors_total 3") {
		t.Fatalf("unexpected metrics response: %d %s", mRec.Code, mRec.Body.String())
	}

	wkRec := httptest.NewRecorder()
	h.ServeHTTP(wkRec, httptest.NewRequest(http.MethodGet, "/vigo-mcp/.well-known/oauth-protected-resource", nil))
	if wkRec.Code != http.StatusOK {
		t.Fatalf("well-known returned %d", wkRec.Code)
	}
	var wk map[string]any
	if err := json.Unmarshal(wkRec.Body.Bytes(), &wk); err != nil || wk["resource"] != "https://tian.go.ro/vigo-mcp" {
		t.Fatalf("unexpected well-known payload: %s err=%v", wkRec.Body.String(), err)
	}

	unauth := httptest.NewRecorder()
	h.ServeHTTP(unauth, httptest.NewRequest(http.MethodPost, "/vigo-mcp/mcp", strings.NewReader("{}")))
	if unauth.Code != http.StatusUnauthorized || !strings.Contains(unauth.Header().Get(headerWWWAuthenticate), "resource_metadata=") {
		t.Fatalf("expected 401 with WWW-Authenticate, got %d %q", unauth.Code, unauth.Header().Get(headerWWWAuthenticate))
	}

	forbReq := httptest.NewRequest(http.MethodPost, "/vigo-mcp/mcp", strings.NewReader("{}"))
	forbReq.Header.Set("Authorization", "Bearer forbidden")
	forb := httptest.NewRecorder()
	h.ServeHTTP(forb, forbReq)
	if forb.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forbidden client, got %d", forb.Code)
	}

	// Fallback RFC 9728 metadata derives resource URL from forwarded headers when ResourceURL is empty.
	hDerived := NewHandler(Config{
		BasePath:         "/vigo-mcp",
		AuthorizationURL: "https://tian.go.ro/hydra",
		AuthEnabled:      false,
		Gateway:          gw,
	})
	wkReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil)
	wkReq.Host = "tian.go.ro"
	wkReq.Header.Set("X-Forwarded-Proto", "https")
	wkReq.Header.Set("X-Forwarded-Prefix", "/vigo-mcp/")
	wkRec2 := httptest.NewRecorder()
	hDerived.ServeHTTP(wkRec2, wkReq)
	var wk2 map[string]any
	if err := json.Unmarshal(wkRec2.Body.Bytes(), &wk2); err != nil || wk2["resource"] != "https://tian.go.ro/vigo-mcp" {
		t.Fatalf("unexpected derived well-known payload: %s err=%v", wkRec2.Body.String(), err)
	}
}
