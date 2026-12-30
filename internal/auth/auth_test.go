package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHydraIntrospector(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != introspectPath || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		tok := r.Form.Get("token")
		var resp map[string]any
		switch tok {
		case "valid-a":
			resp = map[string]any{
				"active":    true,
				"sub":       "svc-vigo",
				"client_id": "vigo-mcp-m2m",
				"scope":     "vigo:read vigo:plan",
				"ext": map[string]any{
					"tenant_id": "tenant-a",
					"story_id":  "STORY-VIGO-0894",
					"job_id":    "job-1",
				},
			}
		case "iazio-reuse":
			resp = map[string]any{
				"active":    true,
				"sub":       "iazio",
				"client_id": "iazio-mcp-gemini",
				"scope":     "vigo:read",
				"tenant_id": "tenant-a",
			}
		case "no-tenant":
			resp = map[string]any{
				"active":    true,
				"sub":       "svc-vigo",
				"client_id": "vigo-mcp-m2m",
				"scope":     "vigo:read",
			}
		case "inactive":
			resp = map[string]any{"active": false}
		case "bad-json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{not-json"))
			return
		case "http-500":
			w.WriteHeader(http.StatusInternalServerError)
			return
		default:
			resp = map[string]any{"active": false}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	in := &HydraIntrospector{AdminURL: srv.URL, HTTP: srv.Client()}

	p, err := in.Introspect(context.Background(), "valid-a")
	if err != nil {
		t.Fatalf("expected valid principal, got %v", err)
	}
	if p.TenantID != "tenant-a" || p.ClientID != "vigo-mcp-m2m" || !p.HasScope(ScopeRead) || p.HasScope(ScopeOperate) {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if p.StoryID != "STORY-VIGO-0894" || p.JobID != "job-1" {
		t.Fatalf("expected story/job claims, got %+v", p)
	}

	if _, err := in.Introspect(context.Background(), "iazio-reuse"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for iazio-mcp reuse, got %v", err)
	}
	if _, err := in.Introspect(context.Background(), "no-tenant"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for missing tenant_id, got %v", err)
	}
	for _, tok := range []string{"", "inactive", "bad-json", "http-500"} {
		if _, err := in.Introspect(context.Background(), tok); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized for %q, got %v", tok, err)
		}
	}
}

func TestHelpersAndM2M(t *testing.T) {
	if _, ok := ParseBearerHeader("Basic abc"); ok {
		t.Fatal("expected non-bearer header rejection")
	}
	got, ok := ParseBearerHeader("Bearer abc.def")
	if !ok || got != "abc.def" {
		t.Fatalf("unexpected bearer parse: %q %v", got, ok)
	}
	admin := Principal{TenantID: "t1", Scopes: map[string]bool{ScopeAdmin: true}}
	if err := RequireScope(admin, ScopeOperate); err != nil {
		t.Fatalf("admin should satisfy operate scope: %v", err)
	}
	reader := Principal{TenantID: "t1", Scopes: map[string]bool{ScopeRead: true}}
	if err := RequireScope(reader, ScopeOperate); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden, got %v", err)
	}
	if err := RequireScope(Principal{Scopes: map[string]bool{ScopeAdmin: true}}, ScopeRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden when tenant missing, got %v", err)
	}

	ctx := WithTraceparent(WithPrincipal(context.Background(), reader), "00-abc-def-01")
	if tp := TraceparentFromContext(ctx); tp != "00-abc-def-01" {
		t.Fatalf("unexpected traceparent: %q", tp)
	}
	if gotP, ok := PrincipalFromContext(ctx); !ok || gotP.TenantID != "t1" {
		t.Fatalf("unexpected context principal: %+v %v", gotP, ok)
	}

	if _, err := NewM2MTokenSource(context.Background(), "https://example/token", "iazio-mcp-gemini", "sec", []string{ScopeRead}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for iazio-mcp client ID, got %v", err)
	}
	if _, err := NewM2MTokenSource(context.Background(), "", "vigo-mcp-m2m", "sec", []string{ScopeRead}); err == nil {
		t.Fatal("expected error for empty tokenURL")
	}
	ts, err := NewM2MTokenSource(context.Background(), "https://example/token", "vigo-mcp-m2m", "sec", []string{ScopeRead})
	if err != nil || ts == nil {
		t.Fatalf("expected valid TokenSource, got err=%v", err)
	}
}
