package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("disk full")
}

func TestPlanParameterPollutionTraversalAuditFailClosedAndErrorClamp(t *testing.T) {
	planHash := strings.Repeat("c", 64)
	var capturedPlan map[string]any
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/lifecycle/plan":
			_ = json.NewDecoder(r.Body).Decode(&capturedPlan)
			_, _ = w.Write([]byte(`{"plan_hash":"` + planHash + `"}`))
		case "/api/v1/lifecycle/run":
			_, _ = w.Write([]byte(`{"job_id":"job-10"}`))
		case "/api/v1/clusters/boom/design":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(strings.Repeat("E", 8192)))
		case "/api/v1/clusters/boom":
			_, _ = w.Write([]byte(`{"id":"boom"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	var auditBuf bytes.Buffer
	gw := &Gateway{
		Client:           client.New(apiSrv.URL, apiSrv.Client()),
		Audit:            audit.NewLogger(&auditBuf),
		MaxResponseBytes: 512,
		Metrics:          &Metrics{},
	}
	_ = gw.NewServer()

	adminCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:  "admin",
		ClientID: "vigo-mcp-m2m",
		TenantID: "tenant-a",
		Scopes:   map[string]bool{auth.ScopeRead: true, auth.ScopePlan: true, auth.ScopeOperate: true, auth.ScopeAdmin: true},
	})

	// F1: caller params must not overwrite canonical cluster_id, action, dry_run, layer, or workers.
	res, _, _ := gw.handlePlanCluster(adminCtx, nil, PlanClusterArgs{
		ClusterID: "c1",
		Action:    "scale",
		Layer:     "cluster",
		Workers:   4,
		Params: map[string]any{
			fieldClusterID: "prod-1",
			"action":       "destroy",
			"dry_run":      false,
			"layer":        "evil",
			"workers":      999,
			"extra":        "kept",
		},
	})
	if res.IsError {
		t.Fatalf("plan returned unexpected error: %+v", res)
	}
	if capturedPlan[fieldClusterID] != "c1" || capturedPlan["action"] != "scale" || capturedPlan["dry_run"] != true || capturedPlan["layer"] != "cluster" || capturedPlan["workers"] != float64(4) || capturedPlan["extra"] != "kept" {
		t.Fatalf("parameter pollution detected in plan payload: %#v", capturedPlan)
	}

	// F2: dot-segments rejected before calling vigo-api.
	if r, _, _ := gw.handleDriftList(adminCtx, nil, DriftArgs{ClusterID: ".."}); !r.IsError {
		t.Fatal("expected traversal rejection in handleDriftList")
	}
	if r, _, _ := gw.handleCostCapGet(adminCtx, nil, ClusterRefArgs{ClusterID: "."}); !r.IsError {
		t.Fatal("expected traversal rejection in handleCostCapGet")
	}
	if r, _, _ := gw.handleDestroyCluster(adminCtx, nil, DestroyClusterArgs{ClusterID: "..", PlanHash: planHash, IdempotencyKey: "k1", ApprovalToken: "sig"}); !r.IsError {
		t.Fatal("expected traversal rejection in handleDestroyCluster")
	}
	if r, _, _ := gw.handleFailoverFederation(adminCtx, nil, FailoverFederationArgs{FederationID: "../x", IdempotencyKey: "k2", ApprovalToken: "sig"}); !r.IsError {
		t.Fatal("expected traversal rejection in handleFailoverFederation")
	}

	// F4: oversized upstream errors are clamped to MaxResponseBytes.
	errRes, _, _ := gw.handleCostCapGet(adminCtx, nil, ClusterRefArgs{ClusterID: "boom"})
	if !errRes.IsError {
		t.Fatal("expected upstream error result")
	}
	if len(errRes.Content) != 1 {
		t.Fatalf("expected 1 content item, got %d", len(errRes.Content))
	}
	txt := errRes.Content[0].(*mcp.TextContent)
	if len(txt.Text) > gw.MaxResponseBytes {
		t.Fatalf("expected clamped error payload <= %d bytes, got %d", gw.MaxResponseBytes, len(txt.Text))
	}

	// F3: audit write failure increments AuditErrorsTotal and fails closed on mutating ops.
	gwFail := &Gateway{
		Client:           client.New(apiSrv.URL, apiSrv.Client()),
		Audit:            audit.NewLogger(failingWriter{}),
		MaxResponseBytes: 4096,
		Metrics:          &Metrics{},
	}
	_ = gwFail.NewServer()
	mutRes, _, _ := gwFail.handleApplyCluster(adminCtx, nil, ApplyClusterArgs{
		ClusterID:      "c1",
		PlanHash:       planHash,
		IdempotencyKey: "k-fail",
	})
	if !mutRes.IsError {
		t.Fatal("expected fail-closed error when audit log write fails on mutating operation")
	}
	if gwFail.Metrics.AuditErrorsTotal.Load() != 1 {
		t.Fatalf("expected AuditErrorsTotal=1, got %d", gwFail.Metrics.AuditErrorsTotal.Load())
	}
}

func TestExtensionToolHandlersAndTiers(t *testing.T) {
	planHash := strings.Repeat("e", 64)
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/extensions":
			_, _ = w.Write([]byte(`[{"id":"postgresql","actions":[{"id":"vacuum-analyze","tier":2},{"id":"rotate-jwk","tier":3,"confirm_required":true}]},{"id":"hydra","actions":[{"id":"rotate-jwk","tier":3,"confirm_required":true}]}]`))
		case "/api/v1/extensions/postgresql/report":
			_, _ = w.Write([]byte(`{"extension_id":"postgresql","status":"WARNING"}`))
		case "/api/v1/extensions/postgresql/plan":
			_, _ = w.Write([]byte(`{"plan_hash":"` + planHash + `"}`))
		case "/api/v1/extensions/postgresql/actions":
			_, _ = w.Write([]byte(`{"status":"COMPLETED"}`))
		case "/api/v1/extensions/postgresql/outcomes":
			_, _ = w.Write([]byte(`{"extension_id":"postgresql","outcomes":[]}`))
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

	opsCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject: "ops", ClientID: "vigo-mcp-m2m", TenantID: "tenant-a",
		Scopes: map[string]bool{auth.ScopeRead: true, auth.ScopePlan: true, auth.ScopeOperate: true},
	})
	adminCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject: "admin", ClientID: "vigo-mcp-m2m", TenantID: "tenant-a",
		Scopes: map[string]bool{auth.ScopeRead: true, auth.ScopePlan: true, auth.ScopeOperate: true, auth.ScopeAdmin: true},
	})

	assertExtensionReadAndPlan(t, gw, opsCtx)
	assertExtensionExecTiers(t, gw, opsCtx, adminCtx, planHash)
}

func assertExtensionReadAndPlan(t *testing.T, gw *Gateway, ctx context.Context) {
	t.Helper()
	if r, _, _ := gw.handleExtensionList(ctx, nil, CommonArgs{}); r.IsError {
		t.Fatalf("extension list failed: %+v", r)
	}
	if r, _, _ := gw.handleExtensionReport(ctx, nil, ExtensionRefArgs{ExtensionID: "postgresql"}); r.IsError {
		t.Fatalf("extension report failed: %+v", r)
	}
	if r, _, _ := gw.handleExtensionReport(ctx, nil, ExtensionRefArgs{ExtensionID: "../secret"}); !r.IsError {
		t.Fatal("expected traversal rejection on report")
	}
	if r, _, _ := gw.handleExtensionOutcomes(ctx, nil, ExtensionRefArgs{ExtensionID: "postgresql"}); r.IsError {
		t.Fatalf("extension outcomes failed: %+v", r)
	}
	if r, _, _ := gw.handleExtensionPlan(ctx, nil, PlanExtensionActionArgs{ExtensionID: "postgresql", ActionID: "vacuum-analyze", Parameters: map[string]any{"table": "events"}}); r.IsError {
		t.Fatalf("extension plan failed: %+v", r)
	}
	if r, _, _ := gw.handleExtensionPlan(ctx, nil, PlanExtensionActionArgs{ExtensionID: "postgresql"}); !r.IsError {
		t.Fatal("expected missing action_id error on plan")
	}
}

func assertExtensionExecTiers(t *testing.T, gw *Gateway, opsCtx, adminCtx context.Context, planHash string) {
	t.Helper()
	if r, _, _ := gw.handleExtensionExecute(opsCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "postgresql", ActionID: "vacuum-analyze", PlanHash: planHash, IdempotencyKey: "ek-1"}); r.IsError {
		t.Fatalf("Tier 2 execute failed: %+v", r)
	}
	if r, _, _ := gw.handleExtensionExecute(opsCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "postgresql", ActionID: "vacuum-analyze", PlanHash: "bad", IdempotencyKey: "ek-2"}); !r.IsError {
		t.Fatal("expected invalid plan_hash rejection")
	}
	if r, _, _ := gw.handleExtensionExecute(opsCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "hydra", ActionID: "rotate-jwk", PlanHash: planHash, IdempotencyKey: "ek-omitted-tier", ApprovalToken: "sig"}); !r.IsError {
		t.Fatal("expected ops scope denied on Tier 3 action even when tier is omitted")
	}
	if r, _, _ := gw.handleExtensionExecute(opsCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "postgresql", ActionID: "unknown-act", PlanHash: planHash, IdempotencyKey: "ek-unknown"}); !r.IsError {
		t.Fatal("expected unknown extension action to fail closed to Tier 3 and deny ops scope")
	}
	if r, _, _ := gw.handleExtensionExecute(adminCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "hydra", ActionID: "rotate-jwk", PlanHash: planHash, IdempotencyKey: "ek-admin-no-tok"}); !r.IsError {
		t.Fatal("expected missing approval_token denied on Tier 3 action even when tier is omitted")
	}
	if r, _, _ := gw.handleExtensionExecute(opsCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "hydra", ActionID: "rotate-jwk", Tier: 3, PlanHash: planHash, IdempotencyKey: "ek-3", ApprovalToken: "sig"}); !r.IsError {
		t.Fatal("expected ops scope denied on Tier 3 extension execute")
	}
	if r, _, _ := gw.handleExtensionExecute(adminCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "hydra", ActionID: "rotate-jwk", Tier: 3, PlanHash: planHash, IdempotencyKey: "ek-4"}); !r.IsError {
		t.Fatal("expected missing approval_token denied on Tier 3 extension execute")
	}
	if r, _, _ := gw.handleExtensionExecute(adminCtx, nil, ExecuteExtensionActionArgs{ExtensionID: "postgresql", ActionID: "vacuum-analyze", Tier: 3, PlanHash: planHash, IdempotencyKey: "ek-5", ApprovalToken: "hmac.ok"}); r.IsError {
		t.Fatalf("Tier 3 admin execute failed: %+v", r)
	}
}

func TestFindingReportSignsCloudEventAndEnforcesScope(t *testing.T) {
	const secret = "test-vigo-cloudevent-secret"
	var gotEvent client.CloudEvent
	var gotSig, gotContentType, gotIdemHeader string
	hookCalls := 0
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hookCalls++
		raw, _ := io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-Vigo-Signature-256")
		gotContentType = r.Header.Get("Content-Type")
		gotIdemHeader = r.Header.Get(auth.IdempotencyHeaderName)
		if gotSig != client.SignCloudEventBody(raw, []byte(secret)) {
			t.Errorf("signature mismatch: got %q", gotSig)
		}
		if err := json.Unmarshal(raw, &gotEvent); err != nil {
			t.Errorf("decode cloudevent: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"ok","incident_id":"inc_hook_1"}`))
	}))
	defer hookSrv.Close()

	var auditBuf bytes.Buffer
	c := client.New("http://127.0.0.1:1", hookSrv.Client())
	c.FindingsWebhookURL = hookSrv.URL
	c.FindingsWebhookSecret = secret
	gw := &Gateway{Client: c, Audit: audit.NewLogger(&auditBuf), MaxResponseBytes: 4096, Metrics: &Metrics{}}
	_ = gw.NewServer()

	opsCtx := auth.WithTraceparent(auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:  "ops",
		ClientID: "vigo-mcp-m2m",
		TenantID: "tenant-a",
		StoryID:  "STORY-VIGO-0900",
		JobID:    "job-ops-1",
		Scopes:   map[string]bool{auth.ScopeRead: true, auth.ScopeOperate: true},
	}), "00-aaaa-bbbb-01")
	res, _, _ := gw.handleFindingReport(opsCtx, nil, FindingReportArgs{
		CommonArgs:       CommonArgs{JobID: "job-7"},
		ClusterID:        "cluster-a",
		IdempotencyKey:   "finding-idem-1",
		FindingType:      "monitoring.finding",
		Summary:          "node saturation detected via vigo-mcp",
		Severity:         "warning",
		ErrorCode:        "monitoring.node_saturation",
		Service:          serviceNameVigoMCP,
		Repo:             serviceNameVigoMCP,
		Submodule:        serviceNameVigoMCP,
		IssueActionClass: "AUTO_REMEDIATE_IN_FLOW",
		Evidence:         map[string]any{"metric": "node_load1"},
	})
	if res.IsError {
		t.Fatalf("finding report returned error: %+v", res)
	}
	if hookCalls != 1 {
		t.Fatalf("expected 1 webhook call, got %d", hookCalls)
	}
	if gotContentType != "application/cloudevents+json" || gotSig == "" {
		t.Fatalf("unexpected webhook headers content-type=%q sig=%q", gotContentType, gotSig)
	}
	if gotIdemHeader != "finding-idem-1" || gotEvent.IdempotencyKey != "finding-idem-1" {
		t.Fatalf("idempotency key not propagated: header=%q event=%q", gotIdemHeader, gotEvent.IdempotencyKey)
	}
	if gotEvent.Type != ceTypeFindingReport || gotEvent.Source != ceSourceVigoMCP || gotEvent.TenantID != "tenant-a" || gotEvent.Subject != "cluster-a" || gotEvent.ID == "" {
		t.Fatalf("unexpected cloudevent envelope: %+v", gotEvent)
	}
	if gotEvent.Traceparent != "00-aaaa-bbbb-01" || gotEvent.Data["summary"] != "node saturation detected via vigo-mcp" || gotEvent.Data["submodule"] != serviceNameVigoMCP || gotEvent.Data["story_id"] != "STORY-VIGO-0900" || gotEvent.Data["job_id"] != "job-7" {
		t.Fatalf("unexpected cloudevent data: %+v", gotEvent.Data)
	}
	if _, ok := gotEvent.Data[fieldEvidence].(map[string]any); !ok {
		t.Fatalf("evidence missing from cloudevent data: %#v", gotEvent.Data[fieldEvidence])
	}

	readerCtx := auth.WithPrincipal(context.Background(), auth.Principal{
		Subject:  "reader",
		ClientID: "vigo-mcp-m2m",
		TenantID: "tenant-a",
		Scopes:   map[string]bool{auth.ScopeRead: true},
	})
	if res, _, _ := gw.handleFindingReport(readerCtx, nil, FindingReportArgs{Summary: "should be denied"}); !res.IsError {
		t.Fatal("expected read-only scope to be denied vigo_finding_report")
	}
	if hookCalls != 1 {
		t.Fatalf("denied finding report must not call webhook, calls=%d", hookCalls)
	}
	if res, _, _ := gw.handleFindingReport(opsCtx, nil, FindingReportArgs{IdempotencyKey: "k"}); !res.IsError {
		t.Fatal("expected missing summary error")
	}
	if res, _, _ := gw.handleFindingReport(opsCtx, nil, FindingReportArgs{Summary: "x", IdempotencyKey: "k", FindingType: "bogus"}); !res.IsError {
		t.Fatal("expected invalid finding_type error")
	}
	if res, _, _ := gw.handleFindingReport(opsCtx, nil, FindingReportArgs{Summary: "x", FindingType: "alert.firing"}); !res.IsError {
		t.Fatal("expected missing idempotency_key/fingerprint denial")
	}
	if hookCalls != 1 {
		t.Fatalf("denied missing idempotency key must not call webhook, calls=%d", hookCalls)
	}
	if res, _, _ := gw.handleFindingReport(opsCtx, nil, FindingReportArgs{Summary: "x", FindingType: "alert.firing", Fingerprint: "fp-fallback"}); res.IsError {
		t.Fatal("expected alert.firing finding type accepted with fingerprint fallback")
	}
	if gotEvent.Type != ceTypeAlertFiring || gotEvent.Subject != "x" || gotEvent.IdempotencyKey != "fp-fallback" || gotIdemHeader != "fp-fallback" {
		t.Fatalf("alert.firing event mapping mismatch: %+v header=%q", gotEvent, gotIdemHeader)
	}

	lines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(lines) < 2 || !strings.Contains(lines[0], toolFindingReport) {
		t.Fatalf("expected audit records for finding report, got %q", auditBuf.String())
	}
}

func TestFindingMetaHelpers(t *testing.T) {
	cases := map[string]string{
		"":                             ceTypeFindingReport,
		"monitoring.finding":           ceTypeFindingReport,
		"alert.firing":                 ceTypeAlertFiring,
		"alert.resolved":               ceTypeAlertResolved,
		"drift.detected":               ceTypeDriftDetected,
		"io.viovy.vigo.drift.detected": ceTypeDriftDetected,
	}
	for raw, want := range cases {
		got, err := findingEventType(raw)
		if err != nil || got != want {
			t.Fatalf("findingEventType(%q) = %q err=%v, want %q", raw, got, err, want)
		}
	}
	if _, err := findingEventType("unknown"); err == nil {
		t.Fatal("expected unknown finding type rejected")
	}
	if len(clampSubject(strings.Repeat("a", 200))) != 120 {
		t.Fatal("expected subject clamp to 120 chars")
	}
	id, err := newCloudEventID()
	if err != nil || len(id) != 32 {
		t.Fatalf("unexpected cloudevent id %q err=%v", id, err)
	}
	cfgGap := &Gateway{Client: &client.Client{}, Audit: audit.NewLogger(&bytes.Buffer{}), MaxResponseBytes: 4096, Metrics: &Metrics{}}
	ctx := auth.WithPrincipal(context.Background(), auth.Principal{ClientID: "vigo-mcp-m2m", TenantID: "tenant-a", Scopes: map[string]bool{auth.ScopeOperate: true}})
	if res, _, _ := cfgGap.handleFindingReport(ctx, nil, FindingReportArgs{Summary: "unconfigured", IdempotencyKey: "k"}); !res.IsError {
		t.Fatal("expected unconfigured findings webhook error")
	}
}
