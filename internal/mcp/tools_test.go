package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/viovy/vigo-mcp/internal/audit"
	"github.com/viovy/vigo-mcp/internal/auth"
	"github.com/viovy/vigo-mcp/internal/client"
)

func TestAllToolHandlersAndValidation(t *testing.T) {
	planHash := strings.Repeat("b", 64)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/clusters":
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte(`[{"id":"c1"}]`))
			} else {
				_, _ = w.Write([]byte(`{"deleted":true}`))
			}
		case "/api/v1/clusters/c1":
			if r.Method == http.MethodDelete {
				_, _ = w.Write([]byte(`{"deleted":true}`))
			} else {
				_, _ = w.Write([]byte(`{"id":"c1"}`))
			}
		case "/api/v1/clusters/c1/design":
			_, _ = w.Write([]byte(`{"cost_cap":50}`))
		case "/api/v1/clusters/c1/sync-state":
			_, _ = w.Write([]byte(`{"synced":true}`))
		case "/api/v1/solutions", "/api/v1/infrastructures", "/api/v1/applications":
			_, _ = w.Write([]byte(`[]`))
		case "/api/v1/observability/health", "/api/v1/observability/targets", "/api/v1/observability/alerts", "/api/v1/observability/metrics":
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/lifecycle/plan":
			_, _ = w.Write([]byte(`{"plan_hash":"` + planHash + `"}`))
		case "/api/v1/lifecycle/run":
			_, _ = w.Write([]byte(`{"job_id":"job-9"}`))
		case "/api/v1/federations/fed-1/failover":
			_, _ = w.Write([]byte(`{"status":"failover_started"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	var auditBuf bytes.Buffer
	gw := &Gateway{
		Client:           client.New(apiSrv.URL, apiSrv.Client()),
		Audit:            audit.NewLogger(&auditBuf),
		MaxResponseBytes: 4096,
		Metrics:          &Metrics{},
	}
	_ = gw.NewServer()

	adminCtx := auth.WithTraceparent(auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:  "admin",
		ClientID: "vigo-mcp-m2m",
		TenantID: "tenant-a",
		Scopes:   map[string]bool{auth.ScopeRead: true, auth.ScopePlan: true, auth.ScopeOperate: true, auth.ScopeAdmin: true},
	}), "00-1111-2222-01")
	common := CommonArgs{StoryID: "STORY-VIGO-0894", JobID: "job-1"}

	if r, _, _ := gw.handleTopologyGet(adminCtx, nil, common); r.IsError {
		t.Fatalf("topology failed: %+v", r)
	}
	if r, _, _ := gw.handleHealthGet(adminCtx, nil, common); r.IsError {
		t.Fatalf("health failed: %+v", r)
	}
	if r, _, _ := gw.handleDriftList(adminCtx, nil, DriftArgs{CommonArgs: common, ClusterID: "c1"}); r.IsError {
		t.Fatalf("drift failed: %+v", r)
	}
	if r, _, _ := gw.handleAlertsList(adminCtx, nil, common); r.IsError {
		t.Fatalf("alerts failed: %+v", r)
	}
	if r, _, _ := gw.handleMetricsQuery(adminCtx, nil, MetricsQueryArgs{CommonArgs: common, Query: "up"}); r.IsError {
		t.Fatalf("metrics failed: %+v", r)
	}
	if r, _, _ := gw.handleMetricsQuery(adminCtx, nil, MetricsQueryArgs{CommonArgs: common}); !r.IsError {
		t.Fatal("expected error for empty query")
	}
	if r, _, _ := gw.handleCostCapGet(adminCtx, nil, ClusterRefArgs{CommonArgs: common, ClusterID: "c1"}); r.IsError {
		t.Fatalf("cost cap failed: %+v", r)
	}
	if r, _, _ := gw.handleCostCapGet(adminCtx, nil, ClusterRefArgs{CommonArgs: common}); !r.IsError {
		t.Fatal("expected error for empty cluster_id")
	}
	if r, _, _ := gw.handlePlanCluster(adminCtx, nil, PlanClusterArgs{CommonArgs: common, ClusterID: "c1", Action: "scale", Layer: "cluster", Workers: 3, Params: map[string]any{"dry": true}}); r.IsError {
		t.Fatalf("plan failed: %+v", r)
	}
	if r, _, _ := gw.handleApplyCluster(adminCtx, nil, ApplyClusterArgs{CommonArgs: common, ClusterID: "c1", Layer: "cluster", PlanHash: planHash, IdempotencyKey: "k1"}); r.IsError {
		t.Fatalf("apply failed: %+v", r)
	}
	if r, _, _ := gw.handleScaleCluster(adminCtx, nil, ScaleClusterArgs{CommonArgs: common, ClusterID: "c1", Workers: 3, PlanHash: planHash, IdempotencyKey: "k2"}); r.IsError {
		t.Fatalf("scale failed: %+v", r)
	}
	if r, _, _ := gw.handleScaleCluster(adminCtx, nil, ScaleClusterArgs{CommonArgs: common, ClusterID: "c1", Workers: 0, PlanHash: planHash, IdempotencyKey: "k3"}); !r.IsError {
		t.Fatal("expected error for workers=0")
	}
	if r, _, _ := gw.handleApproveAction(adminCtx, nil, ApproveActionArgs{CommonArgs: common, ResourceID: "c1", Action: "destroy", PlanHash: planHash, IdempotencyKey: "k4", ApprovalToken: "sig"}); r.IsError {
		t.Fatalf("approve failed: %+v", r)
	}
	if r, _, _ := gw.handleDestroyCluster(adminCtx, nil, DestroyClusterArgs{CommonArgs: common, ClusterID: "c1", PlanHash: planHash, IdempotencyKey: "k5", ApprovalToken: "sig"}); r.IsError {
		t.Fatalf("destroy failed: %+v", r)
	}
	if r, _, _ := gw.handleFailoverFederation(adminCtx, nil, FailoverFederationArgs{CommonArgs: common, FederationID: "fed-1", TargetCluster: "c2", Reason: "dr", IdempotencyKey: "k6", ApprovalToken: "sig"}); r.IsError {
		t.Fatalf("failover failed: %+v", r)
	}
	if r, _, _ := gw.handleTopologyGet(context.Background(), nil, common); !r.IsError {
		t.Fatal("expected error without principal")
	}
	if r, _, _ := gw.handleTopologyGet(adminCtx, nil, CommonArgs{TenantID: "tenant-b"}); !r.IsError {
		t.Fatal("expected cross-tenant denial")
	}

	lines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(lines) < 15 {
		t.Fatalf("expected >=15 audit lines, got %d", len(lines))
	}
	var rec audit.Record
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil || rec.StoryID != "STORY-VIGO-0894" {
		t.Fatalf("unexpected first audit record: %+v err=%v", rec, err)
	}
}
