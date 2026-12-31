package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/viovy/vigo-mcp/internal/auth"
)

func TestClientEndpointsAndHeaders(t *testing.T) {
	var lastAuth, lastTenant, lastTrace, lastPlan, lastIdem, lastApproval string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get(headerAuth)
		lastTenant = r.Header.Get(auth.TenantHeaderName)
		lastTrace = r.Header.Get(auth.TraceparentHeaderName)
		lastPlan = r.Header.Get(auth.PlanHashHeaderName)
		lastIdem = r.Header.Get(auth.IdempotencyHeaderName)
		lastApproval = r.Header.Get(auth.ApprovalHeaderName)
		w.Header().Set(headerContentType, contentTypeJSON)
		switch {
		case r.URL.Path == pathClusters && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"id":"c1"}]`))
		case r.URL.Path == pathSolutions, r.URL.Path == pathInfras, r.URL.Path == pathApps:
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == pathObsHealth, r.URL.Path == pathObsTargets, r.URL.Path == pathObsAlerts, r.URL.Path == pathObsMetrics:
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.URL.Path == pathClusters+"/c1/sync-state":
			_, _ = w.Write([]byte(`{"cluster_id":"c1","synced":true}`))
		case r.URL.Path == pathClusters+"/c1" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"id":"c1","tenant_id":"t-a"}`))
		case r.URL.Path == pathClusters+"/c1/design":
			_, _ = w.Write([]byte(`{"cost_cap":100}`))
		case r.URL.Path == pathLifecyclePlan, r.URL.Path == pathLifecycleRun:
			_, _ = w.Write([]byte(`{"plan_hash":"` + strings.Repeat("a", 64) + `"}`))
		case r.URL.Path == pathClusters+"/c1" && r.Method == http.MethodDelete:
			_, _ = w.Write([]byte(`{"deleted":true}`))
		case r.URL.Path == pathFederations+"/fed-1/failover":
			_, _ = w.Write([]byte(`{"status":"triggered"}`))
		case r.URL.Path == pathClusters+"/missing":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`not found`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, srv.Client())
	meta := CallMeta{
		Principal:      auth.Principal{TenantID: "t-a", RawBearer: "tok-1"},
		Traceparent:    "00-trace-span-01",
		PlanHash:       strings.Repeat("a", 64),
		IdempotencyKey: "idem-1",
		ApprovalHeader: "sig.approved",
	}
	ctx := context.Background()

	if _, err := c.GetTopology(ctx, meta); err != nil {
		t.Fatalf("GetTopology: %v", err)
	}
	if lastAuth != "Bearer tok-1" || lastTenant != "t-a" || lastTrace != "00-trace-span-01" {
		t.Fatalf("unexpected headers: auth=%q tenant=%q trace=%q", lastAuth, lastTenant, lastTrace)
	}
	if _, err := c.GetHealth(ctx, meta); err != nil {
		t.Fatalf("GetHealth: %v", err)
	}
	if res, err := c.GetDrift(ctx, "", meta); err != nil || !json.Valid(res.Body) {
		t.Fatalf("GetDrift(all): %v", err)
	}
	if _, err := c.GetDrift(ctx, "c1", meta); err != nil {
		t.Fatalf("GetDrift(c1): %v", err)
	}
	if _, err := c.ListAlerts(ctx, meta); err != nil {
		t.Fatalf("ListAlerts: %v", err)
	}
	if _, err := c.QueryMetrics(ctx, "up", meta); err != nil {
		t.Fatalf("QueryMetrics: %v", err)
	}
	if _, err := c.GetCostCap(ctx, "c1", meta); err != nil {
		t.Fatalf("GetCostCap: %v", err)
	}
	if _, err := c.PlanCluster(ctx, map[string]any{"cluster_id": "c1"}, meta); err != nil {
		t.Fatalf("PlanCluster: %v", err)
	}
	if _, err := c.RunClusterAction(ctx, map[string]any{"action": "apply"}, meta); err != nil {
		t.Fatalf("RunClusterAction: %v", err)
	}
	if lastPlan != strings.Repeat("a", 64) || lastIdem != "idem-1" || lastApproval != "sig.approved" {
		t.Fatalf("mutation headers missing: plan=%q idem=%q approval=%q", lastPlan, lastIdem, lastApproval)
	}
	if _, err := c.DestroyCluster(ctx, "c1", meta); err != nil {
		t.Fatalf("DestroyCluster: %v", err)
	}
	if _, err := c.FailoverFederation(ctx, "fed-1", map[string]any{"target": "k8s-02"}, meta); err != nil {
		t.Fatalf("FailoverFederation: %v", err)
	}
	var apiErr *VigoStatusError
	if _, err := c.DestroyCluster(ctx, "missing", meta); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 VigoStatusError, got %v", err)
	}
}

func TestValidateResourceIDAndErrorTruncation(t *testing.T) {
	for _, valid := range []string{"c1", "prod-eu-1", "k8s_05.primary", strings.Repeat("a", 128)} {
		if err := ValidateResourceID(valid); err != nil {
			t.Fatalf("expected valid ID %q, got error: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", ".", "..", "a..b", "../admin", "a/b", "-bad", ".bad", strings.Repeat("a", 129)} {
		if err := ValidateResourceID(invalid); err == nil {
			t.Fatalf("expected invalid ID %q to be rejected", invalid)
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(strings.Repeat("x", maxErrorBodyBytes*4)))
	}))
	defer srv.Close()

	c := New(srv.URL, srv.Client())
	meta := CallMeta{Principal: auth.Principal{TenantID: "t-a", RawBearer: "tok-1"}}

	if _, err := c.GetDrift(context.Background(), "..", meta); err == nil {
		t.Fatal("expected dot-segment traversal error in GetDrift")
	}
	if _, err := c.GetCostCap(context.Background(), "..", meta); err == nil {
		t.Fatal("expected dot-segment traversal error in GetCostCap")
	}
	if _, err := c.DestroyCluster(context.Background(), ".", meta); err == nil {
		t.Fatal("expected dot-segment traversal error in DestroyCluster")
	}
	if _, err := c.FailoverFederation(context.Background(), "../clusters", nil, meta); err == nil {
		t.Fatal("expected dot-segment traversal error in FailoverFederation")
	}

	var apiErr *VigoStatusError
	if _, err := c.GetCostCap(context.Background(), "c1", meta); !errors.As(err, &apiErr) {
		t.Fatalf("expected VigoStatusError, got %v", err)
	}
	if len(apiErr.Body) > maxErrorBodyBytes || !strings.HasSuffix(apiErr.Body, "...[truncated]") {
		t.Fatalf("expected truncated error body <= %d bytes, got len=%d", maxErrorBodyBytes, len(apiErr.Body))
	}
}

func TestExtensionClientEndpointsAndTraversal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(headerContentType, contentTypeJSON)
		switch r.URL.Path {
		case pathExtensions:
			_, _ = w.Write([]byte(`[{"id":"postgresql"}]`))
		case pathExtensions + "/postgresql/report":
			_, _ = w.Write([]byte(`{"extension_id":"postgresql","status":"WARNING"}`))
		case pathExtensions + "/postgresql/plan":
			_, _ = w.Write([]byte(`{"plan_hash":"` + strings.Repeat("d", 64) + `"}`))
		case pathExtensions + "/postgresql/actions":
			_, _ = w.Write([]byte(`{"status":"COMPLETED"}`))
		case pathExtensions + "/postgresql/outcomes":
			_, _ = w.Write([]byte(`{"extension_id":"postgresql","outcomes":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, srv.Client())
	meta := CallMeta{Principal: auth.Principal{TenantID: "t-a", RawBearer: "tok-1"}}
	ctx := context.Background()

	if _, err := c.ListExtensions(ctx, meta); err != nil {
		t.Fatalf("ListExtensions: %v", err)
	}
	if _, err := c.GetExtensionReport(ctx, "postgresql", meta); err != nil {
		t.Fatalf("GetExtensionReport: %v", err)
	}
	if _, err := c.PlanExtensionAction(ctx, "postgresql", map[string]any{"action_id": "vacuum-analyze"}, meta); err != nil {
		t.Fatalf("PlanExtensionAction: %v", err)
	}
	if _, err := c.ExecuteExtensionAction(ctx, "postgresql", map[string]any{"action_id": "vacuum-analyze"}, meta); err != nil {
		t.Fatalf("ExecuteExtensionAction: %v", err)
	}
	if _, err := c.ListExtensionOutcomes(ctx, "postgresql", meta); err != nil {
		t.Fatalf("ListExtensionOutcomes: %v", err)
	}
	if _, err := c.GetExtensionReport(ctx, "../secret", meta); err == nil {
		t.Fatal("expected traversal rejection in GetExtensionReport")
	}
	if _, err := c.PlanExtensionAction(ctx, "..", nil, meta); err == nil {
		t.Fatal("expected traversal rejection in PlanExtensionAction")
	}
	if _, err := c.ExecuteExtensionAction(ctx, "a/b", nil, meta); err == nil {
		t.Fatal("expected traversal rejection in ExecuteExtensionAction")
	}
	if _, err := c.ListExtensionOutcomes(ctx, ".", meta); err == nil {
		t.Fatal("expected traversal rejection in ListExtensionOutcomes")
	}
}
