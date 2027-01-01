package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/viovy/vigo-mcp/internal/auth"
)

const (
	defaultTimeout    = 15 * time.Second
	maxResponseBytes  = 4 << 20
	maxErrorBodyBytes = 4096
	contentTypeJSON   = "application/json"
	headerContentType = "Content-Type"
	headerAuth        = "Authorization"
	pathClusters      = "/api/v1/clusters"
	pathSolutions     = "/api/v1/solutions"
	pathInfras        = "/api/v1/infrastructures"
	pathApps          = "/api/v1/applications"
	pathObsAlerts     = "/api/v1/observability/alerts"
	pathObsMetrics    = "/api/v1/observability/metrics"
	pathObsTargets    = "/api/v1/observability/targets"
	pathObsHealth     = "/api/v1/observability/health"
	pathLifecyclePlan = "/api/v1/lifecycle/plan"
	pathLifecycleRun  = "/api/v1/lifecycle/run"
	pathFederations   = "/api/v1/federations"
	pathExtensions    = "/api/v1/extensions"
)

var validResourceIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// ValidateResourceID enforces strict path-segment safety for ViGo resource identifiers,
// rejecting RFC 3986 dot-segments (".", ".."), slashes, and unexpected characters.
func ValidateResourceID(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || strings.Contains(trimmed, "..") || !validResourceIDPattern.MatchString(trimmed) {
		return fmt.Errorf("invalid resource identifier %q", trimmed)
	}
	return nil
}

// TruncateText clamps s to maxBytes without exceeding the limit, appending a truncation marker.
func TruncateText(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const marker = "...[truncated]"
	if maxBytes <= len(marker) {
		return s[:maxBytes]
	}
	return s[:maxBytes-len(marker)] + marker
}

// VigoStatusError wraps a non-2xx HTTP status returned by vigo-api.
// Named distinctly to preserve ADR-0222 decoupling from iazio-core.
type VigoStatusError struct {
	StatusCode int
	Body       string
}

func (e *VigoStatusError) Error() string {
	return fmt.Sprintf("vigo-api returned HTTP %d: %s", e.StatusCode, e.Body)
}

// CallMeta carries per-request propagation headers to vigo-api.
type CallMeta struct {
	Principal      auth.Principal
	Traceparent    string
	PlanHash       string
	IdempotencyKey string
	ApprovalHeader string
}

// Response captures raw JSON and HTTP status returned by vigo-api.
type Response struct {
	StatusCode int
	Body       []byte
}

// Client calls vigo-api /api/v1/* JSON endpoints with zero direct DB/Docker/k8s access.
// It additionally emits signed Vigo CloudEvents to the configured iazio factory
// findings webhook when finding reporting is enabled.
type Client struct {
	BaseURL               string
	FindingsWebhookURL    string
	FindingsWebhookSecret string
	HTTP                  *http.Client
}

// New constructs a Client bound to the vigo-api base URL.
func New(baseURL string, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	return &Client{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		HTTP:    hc,
	}
}

func (c *Client) do(ctx context.Context, method, path string, body any, meta CallMeta) (Response, error) {
	if c.BaseURL == "" {
		return Response{}, fmt.Errorf("vigo-api BaseURL is not configured")
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return Response{}, fmt.Errorf("marshal request body: %w", err)
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return Response{}, fmt.Errorf("build vigo-api request: %w", err)
	}
	applyHeaders(req, body != nil, meta)
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return Response{}, fmt.Errorf("vigo-api request failed: %w", err)
	}
	return readVigoResponse(resp)
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: defaultTimeout}
}

func readVigoResponse(resp *http.Response) (Response, error) {
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return Response{}, fmt.Errorf("read vigo-api response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Response{StatusCode: resp.StatusCode, Body: raw}, &VigoStatusError{
			StatusCode: resp.StatusCode,
			Body:       TruncateText(strings.TrimSpace(string(raw)), maxErrorBodyBytes),
		}
	}
	return Response{StatusCode: resp.StatusCode, Body: raw}, nil
}

func applyHeaders(req *http.Request, hasBody bool, meta CallMeta) {
	req.Header.Set("Accept", contentTypeJSON)
	if hasBody {
		req.Header.Set(headerContentType, contentTypeJSON)
	}
	if tok := strings.TrimSpace(meta.Principal.RawBearer); tok != "" {
		req.Header.Set(headerAuth, "Bearer "+tok)
	}
	if tid := strings.TrimSpace(meta.Principal.TenantID); tid != "" {
		req.Header.Set(auth.TenantHeaderName, tid)
	}
	if tp := strings.TrimSpace(meta.Traceparent); tp != "" {
		req.Header.Set(auth.TraceparentHeaderName, tp)
	}
	if ph := strings.TrimSpace(meta.PlanHash); ph != "" {
		req.Header.Set(auth.PlanHashHeaderName, ph)
	}
	if ik := strings.TrimSpace(meta.IdempotencyKey); ik != "" {
		req.Header.Set(auth.IdempotencyHeaderName, ik)
	}
	if ap := strings.TrimSpace(meta.ApprovalHeader); ap != "" {
		req.Header.Set(auth.ApprovalHeaderName, ap)
	}
}

// GetTopology aggregates clusters, solutions, infrastructures, and applications for the caller's tenant.
func (c *Client) GetTopology(ctx context.Context, meta CallMeta) (Response, error) {
	endpoints := map[string]string{
		"clusters":        pathClusters,
		"solutions":       pathSolutions,
		"infrastructures": pathInfras,
		"applications":    pathApps,
	}
	combined := make(map[string]json.RawMessage, len(endpoints))
	lastStatus := http.StatusOK
	for key, ep := range endpoints {
		res, err := c.do(ctx, http.MethodGet, ep, nil, meta)
		if err != nil {
			return res, err
		}
		lastStatus = res.StatusCode
		combined[key] = json.RawMessage(res.Body)
	}
	merged, err := json.Marshal(combined)
	if err != nil {
		return Response{}, err
	}
	return Response{StatusCode: lastStatus, Body: merged}, nil
}

// GetHealth fetches observability health and Prometheus targets from vigo-api.
func (c *Client) GetHealth(ctx context.Context, meta CallMeta) (Response, error) {
	healthRes, err := c.do(ctx, http.MethodGet, pathObsHealth, nil, meta)
	if err != nil {
		return healthRes, err
	}
	targetsRes, err := c.do(ctx, http.MethodGet, pathObsTargets, nil, meta)
	if err != nil {
		return targetsRes, err
	}
	merged, err := json.Marshal(map[string]json.RawMessage{
		"health":  json.RawMessage(healthRes.Body),
		"targets": json.RawMessage(targetsRes.Body),
	})
	if err != nil {
		return Response{}, err
	}
	return Response{StatusCode: healthRes.StatusCode, Body: merged}, nil
}

// GetDrift returns GitOps sync-state for one cluster or all tenant clusters.
func (c *Client) GetDrift(ctx context.Context, clusterID string, meta CallMeta) (Response, error) {
	if id := strings.TrimSpace(clusterID); id != "" {
		if err := ValidateResourceID(id); err != nil {
			return Response{StatusCode: http.StatusBadRequest}, err
		}
		return c.do(ctx, http.MethodGet, fmt.Sprintf("%s/%s/sync-state", pathClusters, url.PathEscape(id)), nil, meta)
	}
	clustersRes, err := c.do(ctx, http.MethodGet, pathClusters, nil, meta)
	if err != nil {
		return clustersRes, err
	}
	var clusters []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(clustersRes.Body, &clusters); err != nil {
		return clustersRes, nil
	}
	items := make([]json.RawMessage, 0, len(clusters))
	for _, cl := range clusters {
		cid := strings.TrimSpace(cl.ID)
		if cid == "" {
			continue
		}
		if err := ValidateResourceID(cid); err != nil {
			return Response{StatusCode: http.StatusBadGateway}, err
		}
		res, err := c.do(ctx, http.MethodGet, fmt.Sprintf("%s/%s/sync-state", pathClusters, url.PathEscape(cid)), nil, meta)
		if err != nil {
			return res, err
		}
		items = append(items, json.RawMessage(res.Body))
	}
	merged, err := json.Marshal(map[string]any{"clusters": items})
	if err != nil {
		return Response{}, err
	}
	return Response{StatusCode: http.StatusOK, Body: merged}, nil
}

// ListAlerts retrieves normalized tenant-scoped alerts from vigo-api.
func (c *Client) ListAlerts(ctx context.Context, meta CallMeta) (Response, error) {
	return c.do(ctx, http.MethodGet, pathObsAlerts, nil, meta)
}

// QueryMetrics executes a tenant-scoped PromQL query through vigo-api.
func (c *Client) QueryMetrics(ctx context.Context, promQL string, meta CallMeta) (Response, error) {
	q := url.Values{}
	q.Set("query", strings.TrimSpace(promQL))
	return c.do(ctx, http.MethodGet, pathObsMetrics+"?"+q.Encode(), nil, meta)
}

// GetCostCap retrieves cluster metadata and design policy/cost caps.
func (c *Client) GetCostCap(ctx context.Context, clusterID string, meta CallMeta) (Response, error) {
	trimmed := strings.TrimSpace(clusterID)
	if err := ValidateResourceID(trimmed); err != nil {
		return Response{StatusCode: http.StatusBadRequest}, err
	}
	id := url.PathEscape(trimmed)
	clusterRes, err := c.do(ctx, http.MethodGet, pathClusters+"/"+id, nil, meta)
	if err != nil {
		return clusterRes, err
	}
	designRes, err := c.do(ctx, http.MethodGet, pathClusters+"/"+id+"/design", nil, meta)
	if err != nil {
		return designRes, err
	}
	merged, err := json.Marshal(map[string]json.RawMessage{
		"cluster": json.RawMessage(clusterRes.Body),
		"design":  json.RawMessage(designRes.Body),
	})
	if err != nil {
		return Response{}, err
	}
	return Response{StatusCode: http.StatusOK, Body: merged}, nil
}

// PlanCluster invokes dry-run lifecycle planning via POST /api/v1/lifecycle/plan.
func (c *Client) PlanCluster(ctx context.Context, payload map[string]any, meta CallMeta) (Response, error) {
	return c.do(ctx, http.MethodPost, pathLifecyclePlan, payload, meta)
}

// RunClusterAction invokes a plan-hash-bound lifecycle action via POST /api/v1/lifecycle/run.
func (c *Client) RunClusterAction(ctx context.Context, payload map[string]any, meta CallMeta) (Response, error) {
	return c.do(ctx, http.MethodPost, pathLifecycleRun, payload, meta)
}

// DestroyCluster invokes Tier-3 approval-gated cluster deletion.
func (c *Client) DestroyCluster(ctx context.Context, clusterID string, meta CallMeta) (Response, error) {
	trimmed := strings.TrimSpace(clusterID)
	if err := ValidateResourceID(trimmed); err != nil {
		return Response{StatusCode: http.StatusBadRequest}, err
	}
	return c.do(ctx, http.MethodDelete, pathClusters+"/"+url.PathEscape(trimmed), nil, meta)
}

// FailoverFederation invokes Tier-3 approval-gated federation failover.
func (c *Client) FailoverFederation(ctx context.Context, federationID string, payload map[string]any, meta CallMeta) (Response, error) {
	trimmed := strings.TrimSpace(federationID)
	if err := ValidateResourceID(trimmed); err != nil {
		return Response{StatusCode: http.StatusBadRequest}, err
	}
	return c.do(ctx, http.MethodPost, pathFederations+"/"+url.PathEscape(trimmed)+"/failover", payload, meta)
}

// ListExtensions fetches registered platform extensions and AppPlugin v2 descriptors.
func (c *Client) ListExtensions(ctx context.Context, meta CallMeta) (Response, error) {
	return c.do(ctx, http.MethodGet, pathExtensions, nil, meta)
}

// GetExtensionReport collects a health/audit report for the given extension ID.
func (c *Client) GetExtensionReport(ctx context.Context, extensionID string, meta CallMeta) (Response, error) {
	trimmed := strings.TrimSpace(extensionID)
	if err := ValidateResourceID(trimmed); err != nil {
		return Response{StatusCode: http.StatusBadRequest}, err
	}
	return c.do(ctx, http.MethodGet, pathExtensions+"/"+url.PathEscape(trimmed)+"/report", nil, meta)
}

// PlanExtensionAction generates a dry-run plan and SHA-256 plan_hash for an extension action.
func (c *Client) PlanExtensionAction(ctx context.Context, extensionID string, payload map[string]any, meta CallMeta) (Response, error) {
	trimmed := strings.TrimSpace(extensionID)
	if err := ValidateResourceID(trimmed); err != nil {
		return Response{StatusCode: http.StatusBadRequest}, err
	}
	return c.do(ctx, http.MethodPost, pathExtensions+"/"+url.PathEscape(trimmed)+"/plan", payload, meta)
}

// ExecuteExtensionAction invokes a Tier 2/3 extension remediation action.
func (c *Client) ExecuteExtensionAction(ctx context.Context, extensionID string, payload map[string]any, meta CallMeta) (Response, error) {
	trimmed := strings.TrimSpace(extensionID)
	if err := ValidateResourceID(trimmed); err != nil {
		return Response{StatusCode: http.StatusBadRequest}, err
	}
	return c.do(ctx, http.MethodPost, pathExtensions+"/"+url.PathEscape(trimmed)+"/actions", payload, meta)
}

// ListExtensionOutcomes fetches recorded remediation outcomes and promotion candidates.
func (c *Client) ListExtensionOutcomes(ctx context.Context, extensionID string, meta CallMeta) (Response, error) {
	trimmed := strings.TrimSpace(extensionID)
	if err := ValidateResourceID(trimmed); err != nil {
		return Response{StatusCode: http.StatusBadRequest}, err
	}
	return c.do(ctx, http.MethodGet, pathExtensions+"/"+url.PathEscape(trimmed)+"/outcomes", nil, meta)
}
