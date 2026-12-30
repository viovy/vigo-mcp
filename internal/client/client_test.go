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
