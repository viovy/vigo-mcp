package e2e

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/viovy/vigo-mcp/internal/audit"
	"github.com/viovy/vigo-mcp/internal/auth"
	"github.com/viovy/vigo-mcp/internal/client"
	"github.com/viovy/vigo-mcp/internal/config"
	mcpserver "github.com/viovy/vigo-mcp/internal/mcp"
	"github.com/viovy/vigo-mcp/internal/remoteserver"
)

type mockFixture struct {
	prom   *httptest.Server
	am     *httptest.Server
	hydra  *httptest.Server
	api    *httptest.Server
	gwSrv  *httptest.Server
	auditP string
	gw     *mcpserver.Gateway
}

func newFixture(t *testing.T) *mockFixture {
	t.Helper()
	validPlanHash := strings.Repeat("c", 64)

	prom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/query":
			if strings.Contains(r.URL.Query().Get("query"), "huge_metric") {
				_, _ = w.Write([]byte(`{"status":"success","data":{"blob":"` + strings.Repeat("m", 5000) + `"}}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"data": map[string]any{
					"result": []map[string]any{
						{"metric": map[string]string{"tenant": r.URL.Query().Get("tenant")}, "value": []any{1, "42"}},
					},
				},
			})
		case "/api/v1/targets":
			_, _ = w.Write([]byte(`{"status":"success","data":{"activeTargets":[{"labels":{"tenant":"tenant-a"}}]}}`))
		case "/-/healthy":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(prom.Close)

	am := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v2/alerts":
			_, _ = w.Write([]byte(`[{"labels":{"alertname":"HighCPU","tenant":"tenant-a"},"status":{"state":"active"}}]`))
		case "/-/healthy":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(am.Close)

	hydra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/admin/oauth2/introspect" {
			http.NotFound(w, r)
			return
		}
		_ = r.ParseForm()
		switch r.Form.Get("token") {
		case "tok-tenant-a-read":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true, "sub": "agent-a", "client_id": "vigo-mcp-m2m",
				"scope": "vigo:read vigo:plan", "ext": map[string]any{"tenant_id": "tenant-a", "story_id": "STORY-VIGO-0894", "job_id": "job-e2e"},
			})
		case "tok-tenant-a-ops":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true, "sub": "ops-a", "client_id": "vigo-mcp-m2m",
				"scope": "vigo:read vigo:plan vigo:operate", "ext": map[string]any{"tenant_id": "tenant-a"},
			})
		case "tok-tenant-a-admin":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true, "sub": "admin-a", "client_id": "vigo-mcp-m2m",
				"scope": "vigo:read vigo:plan vigo:operate vigo:admin", "ext": map[string]any{"tenant_id": "tenant-a"},
			})
		case "tok-tenant-b-read":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true, "sub": "agent-b", "client_id": "vigo-mcp-m2m",
				"scope": "vigo:read", "ext": map[string]any{"tenant_id": "tenant-b"},
			})
		case "tok-no-tenant":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true, "sub": "orphan", "client_id": "vigo-mcp-m2m", "scope": "vigo:read",
			})
		case "tok-iazio-mcp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"active": true, "sub": "iazio", "client_id": "iazio-mcp-gemini", "scope": "vigo:read", "tenant_id": "tenant-a",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
		}
	}))
	t.Cleanup(hydra.Close)

	proxyHandler := func(w http.ResponseWriter, target *httptest.Server, rawPath string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, rawPath, nil)
		target.Config.Handler.ServeHTTP(rec, req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.Code)
		_, _ = io.Copy(w, rec.Body)
	}

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant := r.Header.Get(auth.TenantHeaderName)
		if tenant == "" {
			http.Error(w, "missing X-Tenant-ID", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/v1/clusters" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "cluster-" + tenant, "tenant_id": tenant}})
		case r.URL.Path == "/api/v1/solutions", r.URL.Path == "/api/v1/infrastructures", r.URL.Path == "/api/v1/applications":
			_, _ = w.Write([]byte(`[]`))
		case r.URL.Path == "/api/v1/observability/health":
			_, _ = w.Write([]byte(`{"prometheus":"up","alertmanager":"up"}`))
		case r.URL.Path == "/api/v1/observability/targets":
			proxyHandler(w, prom, "/api/v1/targets")
		case r.URL.Path == "/api/v1/observability/alerts":
			proxyHandler(w, am, "/api/v2/alerts")
		case r.URL.Path == "/api/v1/observability/metrics":
			proxyHandler(w, prom, "/api/v1/query?tenant="+tenant+"&query="+r.URL.Query().Get("query"))
		case r.URL.Path == "/api/v1/lifecycle/plan":
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "plan_hash": validPlanHash})
		case r.URL.Path == "/api/v1/lifecycle/run":
			if r.Header.Get(auth.PlanHashHeaderName) != validPlanHash || r.Header.Get(auth.IdempotencyHeaderName) == "" {
				http.Error(w, "plan hash or idempotency missing", http.StatusPreconditionRequired)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "accepted", "tenant_id": tenant, "plan_hash": validPlanHash})
		case strings.HasPrefix(r.URL.Path, "/api/v1/clusters/") && r.Method == http.MethodDelete:
			if r.Header.Get(auth.ApprovalHeaderName) == "" || r.Header.Get(auth.PlanHashHeaderName) != validPlanHash {
				http.Error(w, "approval required", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true, "tenant_id": tenant})
		case strings.HasPrefix(r.URL.Path, "/api/v1/federations/") && strings.HasSuffix(r.URL.Path, "/failover"):
			if r.Header.Get(auth.ApprovalHeaderName) == "" {
				http.Error(w, "approval required", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "failover_accepted"})
		case r.URL.Path == "/api/v1/extensions" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`[{"id":"postgresql","actions":[{"id":"vacuum-analyze","tier":2},{"id":"rotate-jwk","tier":3,"confirm_required":true}]},{"id":"hydra","actions":[{"id":"rotate-jwk","tier":3,"confirm_required":true}]}]`))
		case r.URL.Path == "/api/v1/extensions/postgresql/report":
			_, _ = w.Write([]byte(`{"extension_id":"postgresql","blob":"` + strings.Repeat("z", 4000) + `"}`))
		case r.URL.Path == "/api/v1/extensions/postgresql/plan":
			_ = json.NewEncoder(w).Encode(map[string]any{"plan_hash": validPlanHash, "tier": 2})
		case r.URL.Path == "/api/v1/extensions/postgresql/actions":
			if r.Header.Get(auth.PlanHashHeaderName) != validPlanHash || r.Header.Get(auth.IdempotencyHeaderName) == "" {
				http.Error(w, "plan hash or idempotency missing", http.StatusPreconditionRequired)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "COMPLETED", "plan_hash": validPlanHash})
		case r.URL.Path == "/api/v1/extensions/postgresql/outcomes":
			_, _ = w.Write([]byte(`{"extension_id":"postgresql","outcomes":[{"action_id":"vacuum-analyze","status":"SUCCESS"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(api.Close)

	auditP := filepath.Join(t.TempDir(), "vigo-mcp-audit.jsonl")
	auditLogger, err := audit.OpenFileLogger(auditP)
	if err != nil {
		t.Fatalf("OpenFileLogger: %v", err)
	}
	t.Cleanup(func() { _ = auditLogger.Close() })

	gw := &mcpserver.Gateway{
		Client:           client.New(api.URL, api.Client()),
		Audit:            auditLogger,
		MaxResponseBytes: 1024,
		Metrics:          &mcpserver.Metrics{},
	}
	h := remoteserver.NewHandler(remoteserver.Config{
		BasePath:         "/vigo-mcp",
		ResourceURL:      "https://tian.go.ro/vigo-mcp",
		AuthorizationURL: "https://tian.go.ro/hydra",
		AuthEnabled:      true,
		Introspector:     &auth.HydraIntrospector{AdminURL: hydra.URL, HTTP: hydra.Client()},
		Gateway:          gw,
	})
	gwSrv := httptest.NewServer(h)
	t.Cleanup(gwSrv.Close)

	return &mockFixture{prom: prom, am: am, hydra: hydra, api: api, gwSrv: gwSrv, auditP: auditP, gw: gw}
}

type bearerRoundTripper struct {
	base        http.RoundTripper
	bearer      string
	traceparent string
}

func (b bearerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if b.bearer != "" {
		clone.Header.Set("Authorization", "Bearer "+b.bearer)
	}
	if b.traceparent != "" {
		clone.Header.Set(auth.TraceparentHeaderName, b.traceparent)
	}
	return b.base.RoundTrip(clone)
}

func connectSession(t *testing.T, url, bearer, traceparent string) *mcp.ClientSession {
	t.Helper()
	httpClient := &http.Client{Transport: bearerRoundTripper{base: http.DefaultTransport, bearer: bearer, traceparent: traceparent}}
	mc := mcp.NewClient(&mcp.Implementation{Name: "e2e-test-client", Version: "1.0.0"}, nil)
	session, err := mc.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   url + "/vigo-mcp/mcp",
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("Connect(%s) failed: %v", bearer, err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func callText(t *testing.T, s *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s) transport error: %v", tool, err)
	}
	if len(res.Content) == 0 {
		return "", res.IsError
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("unexpected content type %T", res.Content[0])
	}
	return tc.Text, res.IsError
}

func TestE2EAuthSegregationAndStaticTokenBan(t *testing.T) {
	f := newFixture(t)

	// Static VIGO_API_TOKEN fallback is rejected at config validation.
	t.Setenv("VIGO_API_URL", f.api.URL)
	t.Setenv(config.ProhibitedStaticAuthEnv, "static-forbidden")
	if err := config.LoadConfig().Validate(); err == nil {
		t.Fatal("expected config validation error when VIGO_API_TOKEN is set")
	}

	// Segregated iazio-mcp credential and missing-tenant tokens are denied at HTTP layer.
	for _, tc := range []struct {
		tok  string
		want int
	}{
		{"tok-iazio-mcp", http.StatusForbidden},
		{"tok-no-tenant", http.StatusForbidden},
		{"tok-expired", http.StatusUnauthorized},
	} {
		req, _ := http.NewRequest(http.MethodPost, f.gwSrv.URL+"/vigo-mcp/mcp", strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+tc.tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("token %q returned HTTP %d, want %d", tc.tok, resp.StatusCode, tc.want)
		}
	}
}

func TestE2ETenancyApprovalsClampingAndAudit(t *testing.T) {
	f := newFixture(t)
	planHash := strings.Repeat("c", 64)

	readerA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-read", "00-aaaa-bbbb-01")
	readerB := connectSession(t, f.gwSrv.URL, "tok-tenant-b-read", "00-bbbb-cccc-01")
	opsA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-ops", "00-cccc-dddd-01")
	adminA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-admin", "00-dddd-eeee-01")

	// Multi-tenant isolation: A sees cluster-tenant-a, B sees cluster-tenant-b; spoofing denied.
	txtA, isErr := callText(t, readerA, "vigo_topology_get", map[string]any{"story_id": "STORY-VIGO-0894", "job_id": "job-e2e"})
	if isErr || !strings.Contains(txtA, "cluster-tenant-a") || strings.Contains(txtA, "cluster-tenant-b") {
		t.Fatalf("tenant A topology mismatch: err=%v body=%s", isErr, txtA)
	}
	txtB, isErr := callText(t, readerB, "vigo_topology_get", map[string]any{})
	if isErr || !strings.Contains(txtB, "cluster-tenant-b") || strings.Contains(txtB, "cluster-tenant-a") {
		t.Fatalf("tenant B topology mismatch: err=%v body=%s", isErr, txtB)
	}
	if _, isErr := callText(t, readerA, "vigo_topology_get", map[string]any{"tenant_id": "tenant-b"}); !isErr {
		t.Fatal("expected cross-tenant spoof to be denied")
	}

	// Read-only observability & clamping against mock-prometheus and mock-alertmanager.
	if txt, isErr := callText(t, readerA, "vigo_alerts_list", map[string]any{}); isErr || !strings.Contains(txt, "HighCPU") {
		t.Fatalf("alerts failed: err=%v body=%s", isErr, txt)
	}
	clampedTxt, isErr := callText(t, readerA, "vigo_metrics_query", map[string]any{"query": "huge_metric"})
	if isErr || len(clampedTxt) > 1024 {
		t.Fatalf("expected clamped response <= 1024 bytes, err=%v len=%d", isErr, len(clampedTxt))
	}
	var clampedMap map[string]any
	if err := json.Unmarshal([]byte(clampedTxt), &clampedMap); err != nil || clampedMap["truncated"] != true {
		t.Fatalf("expected valid truncated JSON envelope, err=%v body=%s", err, clampedTxt)
	}

	// Tier 1 plan succeeds; Tier 2 apply denied for read-only token, missing plan_hash, or missing idempotency_key.
	if txt, isErr := callText(t, readerA, "vigo_plan_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "action": "apply"}); isErr || !strings.Contains(txt, planHash) {
		t.Fatalf("plan failed: err=%v body=%s", isErr, txt)
	}
	if _, isErr := callText(t, readerA, "vigo_apply_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "plan_hash": planHash, "idempotency_key": "k1"}); !isErr {
		t.Fatal("expected reader scope to be denied vigo_apply_cluster")
	}
	if _, isErr := callText(t, opsA, "vigo_apply_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "plan_hash": "bad", "idempotency_key": "k1"}); !isErr {
		t.Fatal("expected invalid plan_hash denial")
	}
	if _, isErr := callText(t, opsA, "vigo_apply_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "plan_hash": planHash}); !isErr {
		t.Fatal("expected missing idempotency_key denial")
	}
	if txt, isErr := callText(t, opsA, "vigo_apply_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "plan_hash": planHash, "idempotency_key": "k1"}); isErr || !strings.Contains(txt, "accepted") {
		t.Fatalf("expected apply success, err=%v body=%s", isErr, txt)
	}

	// Tier 3 destroy & failover require admin scope AND approval_token.
	if _, isErr := callText(t, opsA, "vigo_destroy_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "plan_hash": planHash, "idempotency_key": "k2", "approval_token": "sig"}); !isErr {
		t.Fatal("expected ops scope to be denied destroy")
	}
	if _, isErr := callText(t, adminA, "vigo_destroy_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "plan_hash": planHash, "idempotency_key": "k2"}); !isErr {
		t.Fatal("expected destroy without approval_token to be denied")
	}
	if txt, isErr := callText(t, adminA, "vigo_destroy_cluster", map[string]any{"cluster_id": "cluster-tenant-a", "plan_hash": planHash, "idempotency_key": "k2", "approval_token": "hmac.ok"}); isErr || !strings.Contains(txt, "deleted") {
		t.Fatalf("expected destroy success, err=%v body=%s", isErr, txt)
	}
	if txt, isErr := callText(t, adminA, "vigo_failover_federation", map[string]any{"federation_id": "fed-1", "idempotency_key": "k3", "approval_token": "hmac.ok"}); isErr || !strings.Contains(txt, "failover_accepted") {
		t.Fatalf("expected failover success, err=%v body=%s", isErr, txt)
	}

	// Immutable JSONL audit log captures ALLOW and DENY records with correlation metadata.
	raw, err := os.ReadFile(f.auditP)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	var sawAllow, sawDeny, sawClamped bool
	for _, line := range lines {
		var rec audit.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid audit JSONL line: %v", err)
		}
		if rec.Decision == audit.DecisionAllow && rec.StoryID == "STORY-VIGO-0894" && rec.Traceparent == "00-aaaa-bbbb-01" {
			sawAllow = true
		}
		if rec.Decision == audit.DecisionDeny {
			sawDeny = true
		}
		if rec.Truncated && rec.ClampedBytes > 0 {
			sawClamped = true
		}
	}
	if !sawAllow || !sawDeny || !sawClamped {
		t.Fatalf("audit incomplete: sawAllow=%v sawDeny=%v sawClamped=%v lines=%d", sawAllow, sawDeny, sawClamped, len(lines))
	}
}

func TestE2EExtensionToolsAndTierEnforcement(t *testing.T) {
	f := newFixture(t)
	planHash := strings.Repeat("c", 64)
	readerA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-read", "00-1111-2222-01")
	opsA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-ops", "00-3333-4444-01")
	adminA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-admin", "00-5555-6666-01")

	toolsRes, err := readerA.ListTools(context.Background(), nil)
	if err != nil || len(toolsRes.Tools) != 18 {
		t.Fatalf("expected 18 registered MCP tools, got %d err=%v", len(toolsRes.Tools), err)
	}
	hasFindingTool := false
	for _, tool := range toolsRes.Tools {
		if tool.Name == "vigo_finding_report" {
			hasFindingTool = true
		}
	}
	if !hasFindingTool {
		t.Fatal("expected vigo_finding_report tool registered")
	}
	if txt, isErr := callText(t, readerA, "vigo_extension_list", map[string]any{}); isErr || !strings.Contains(txt, "postgresql") {
		t.Fatalf("vigo_extension_list failed: err=%v body=%s", isErr, txt)
	}
	repTxt, isErr := callText(t, readerA, "vigo_extension_report", map[string]any{"extension_id": "postgresql"})
	if isErr || len(repTxt) > 1024 {
		t.Fatalf("expected clamped extension report <=1024 bytes, err=%v len=%d", isErr, len(repTxt))
	}
	if txt, isErr := callText(t, readerA, "vigo_extension_plan", map[string]any{"extension_id": "postgresql", "action_id": "vacuum-analyze"}); isErr || !strings.Contains(txt, planHash) {
		t.Fatalf("vigo_extension_plan failed: err=%v body=%s", isErr, txt)
	}
	if _, isErr := callText(t, opsA, "vigo_extension_execute", map[string]any{"extension_id": "postgresql", "action_id": "vacuum-analyze", "plan_hash": planHash, "idempotency_key": "ext-1"}); isErr {
		t.Fatal("expected Tier 2 vigo_extension_execute success")
	}
	if _, isErr := callText(t, opsA, "vigo_extension_execute", map[string]any{"extension_id": "postgresql", "action_id": "rotate-jwk", "plan_hash": planHash, "idempotency_key": "ext-omitted", "approval_token": "sig"}); !isErr {
		t.Fatal("expected ops scope denied for Tier 3 vigo_extension_execute when tier is omitted")
	}
	if _, isErr := callText(t, opsA, "vigo_extension_execute", map[string]any{"extension_id": "postgresql", "action_id": "rotate-jwk", "tier": 3, "plan_hash": planHash, "idempotency_key": "ext-2", "approval_token": "sig"}); !isErr {
		t.Fatal("expected ops scope denied for Tier 3 vigo_extension_execute")
	}
	if _, isErr := callText(t, adminA, "vigo_extension_execute", map[string]any{"extension_id": "postgresql", "action_id": "rotate-jwk", "tier": 3, "plan_hash": planHash, "idempotency_key": "ext-3", "approval_token": "hmac.ok"}); isErr {
		t.Fatal("expected admin Tier 3 vigo_extension_execute success")
	}
	if txt, isErr := callText(t, readerA, "vigo_extension_outcomes", map[string]any{"extension_id": "postgresql"}); isErr || !strings.Contains(txt, "vacuum-analyze") {
		t.Fatalf("vigo_extension_outcomes failed: err=%v body=%s", isErr, txt)
	}
	if _, isErr := callText(t, readerA, "vigo_extension_report", map[string]any{"extension_id": "../secret"}); !isErr {
		t.Fatal("expected path traversal denial on vigo_extension_report")
	}
}

func TestE2EFindingReportBridgeToFactoryWebhook(t *testing.T) {
	f := newFixture(t)
	const secret = "e2e-vigo-findings-secret"
	var gotEvent client.CloudEvent
	var gotSig string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-Vigo-Signature-256")
		if gotSig != client.SignCloudEventBody(raw, []byte(secret)) {
			t.Errorf("invalid cloudevent signature: %q", gotSig)
		}
		if err := json.Unmarshal(raw, &gotEvent); err != nil {
			t.Errorf("decode cloudevent: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"ok","incident_id":"inc_e2e_1"}`))
	}))
	t.Cleanup(hook.Close)
	f.gw.Client.FindingsWebhookURL = hook.URL
	f.gw.Client.FindingsWebhookSecret = secret

	readerA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-read", "00-1111-2222-01")
	opsA := connectSession(t, f.gwSrv.URL, "tok-tenant-a-ops", "00-3333-4444-01")
	if _, isErr := callText(t, readerA, "vigo_finding_report", map[string]any{"summary": "denied"}); !isErr {
		t.Fatal("expected read-only token denied vigo_finding_report")
	}
	txt, isErr := callText(t, opsA, "vigo_finding_report", map[string]any{
		"summary":         "node saturation detected via vigo-mcp",
		"finding_type":    "monitoring.finding",
		"idempotency_key": "e2e-finding-1",
		"cluster_id":      "cluster-tenant-a",
		"severity":        "warning",
		"error_code":      "monitoring.node_saturation",
		"service":         "vigo-mcp",
		"submodule":       "vigo-mcp",
		"story_id":        "STORY-VIGO-0900",
	})
	if isErr || !strings.Contains(txt, "inc_e2e_1") {
		t.Fatalf("vigo_finding_report failed: err=%v body=%s", isErr, txt)
	}
	if gotEvent.Source != "urn:viovy:vigo-mcp" || gotEvent.Type != "io.viovy.vigo.finding.reported" || gotEvent.TenantID != "tenant-a" {
		t.Fatalf("unexpected cloudevent envelope: %+v", gotEvent)
	}
	if gotEvent.Data["summary"] != "node saturation detected via vigo-mcp" || gotEvent.Data["submodule"] != "vigo-mcp" {
		t.Fatalf("unexpected cloudevent data: %+v", gotEvent.Data)
	}
	if gotEvent.IdempotencyKey != "e2e-finding-1" {
		t.Fatalf("unexpected cloudevent idempotencykey: %q", gotEvent.IdempotencyKey)
	}
}
