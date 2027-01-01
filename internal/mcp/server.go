package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/viovy/vigo-mcp/internal/audit"
	"github.com/viovy/vigo-mcp/internal/auth"
	"github.com/viovy/vigo-mcp/internal/clamp"
	"github.com/viovy/vigo-mcp/internal/client"
)

const (
	tierRead    = 0
	tierPlan    = 1
	tierOperate = 2
	tierAdmin   = 3

	errMissingPrincipal   = "unauthorized: authenticated principal required"
	errCrossTenant        = "forbidden: requested tenant_id does not match authenticated caller"
	errInvalidPlanHash    = "plan_hash must be a 64-character lowercase hexadecimal SHA-256 digest"
	errMissingIdemKey     = "idempotency_key is required for mutating operations"
	errMissingApproval    = "approval_token is required for Tier 3 operations"
	errMissingClusterID   = "cluster_id is required"
	errMissingFedID       = "federation_id is required"
	errMissingExtensionID = "extension_id is required"
	errMissingQuery       = "query is required"
	errMissingAction      = "action is required"
	errMissingActionID    = "action_id is required"
	fieldError            = "error"
	fieldTool             = "tool"
	maxAuditErrorBytes    = 4096
)

var hex64Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Metrics tracks Prometheus counters for gateway operations.
type Metrics struct {
	ToolCallsTotal   atomic.Int64
	ToolDenialsTotal atomic.Int64
	ClampedTotal     atomic.Int64
	AuditErrorsTotal atomic.Int64
}

// Gateway bundles dependencies shared by Streamable HTTP and stdio MCP servers.
type Gateway struct {
	Client            *client.Client
	Audit             *audit.Logger
	MaxResponseBytes  int
	Version           string
	Metrics           *Metrics
	FallbackPrincipal *auth.Principal
}

// NewServer constructs an MCP server with all 18 tiered ViGo tools registered.
func (g *Gateway) NewServer() *mcp.Server {
	if g.Metrics == nil {
		g.Metrics = &Metrics{}
	}
	ver := g.Version
	if ver == "" {
		ver = "0.1.0"
	}
	srv := mcp.NewServer(&mcp.Implementation{
		Name:    serviceNameVigoMCP,
		Version: ver,
	}, nil)
	g.registerTools(srv)
	return srv
}

type callSpec struct {
	Tool           string
	Tier           int
	RequiredScope  string
	TenantOverride string
	ResourceID     string
	PlanHash       string
	IdempotencyKey string
	ApprovalValue  string
	StoryID        string
	JobID          string
	RequirePlan    bool
	RequireIdem    bool
	RequireApprove bool
}

func (g *Gateway) resolvePrincipal(ctx context.Context) (auth.Principal, error) {
	if p, ok := auth.PrincipalFromContext(ctx); ok {
		return p, nil
	}
	if g.FallbackPrincipal != nil {
		return *g.FallbackPrincipal, nil
	}
	return auth.Principal{}, errors.New(errMissingPrincipal)
}

func validateCallPreconditions(p auth.Principal, spec callSpec) error {
	if auth.IsForbiddenClientID(p.ClientID) {
		return fmt.Errorf("%w: client %q is segregated from vigo-mcp", auth.ErrForbidden, p.ClientID)
	}
	if err := auth.RequireScope(p, spec.RequiredScope); err != nil {
		return err
	}
	if t := strings.TrimSpace(spec.TenantOverride); t != "" && t != p.TenantID {
		return errors.New(errCrossTenant)
	}
	if spec.RequirePlan && !hex64Pattern.MatchString(strings.TrimSpace(spec.PlanHash)) {
		return errors.New(errInvalidPlanHash)
	}
	if spec.RequireIdem && strings.TrimSpace(spec.IdempotencyKey) == "" {
		return errors.New(errMissingIdemKey)
	}
	if spec.RequireApprove && strings.TrimSpace(spec.ApprovalValue) == "" {
		return errors.New(errMissingApproval)
	}
	return nil
}

type callAuditMeta struct {
	storyID     string
	jobID       string
	traceparent string
	start       time.Time
}

func (g *Gateway) executeTool(
	ctx context.Context,
	spec callSpec,
	invoke func(ctx context.Context, meta client.CallMeta) (client.Response, error),
) (*mcp.CallToolResult, any, error) {
	start := time.Now()
	g.Metrics.ToolCallsTotal.Add(1)

	p, err := g.resolvePrincipal(ctx)
	am := callAuditMeta{
		storyID:     firstNonEmpty(spec.StoryID, p.StoryID),
		jobID:       firstNonEmpty(spec.JobID, p.JobID),
		traceparent: auth.TraceparentFromContext(ctx),
		start:       start,
	}
	if err != nil {
		return g.recordDeny(spec, p, am, http.StatusUnauthorized, err), nil, nil
	}
	if err := validateCallPreconditions(p, spec); err != nil {
		status := http.StatusForbidden
		if !errors.Is(err, auth.ErrForbidden) && err.Error() != errCrossTenant {
			status = http.StatusBadRequest
		}
		return g.recordDeny(spec, p, am, status, err), nil, nil
	}

	meta := client.CallMeta{
		Principal:      p,
		Traceparent:    am.traceparent,
		PlanHash:       strings.TrimSpace(spec.PlanHash),
		IdempotencyKey: strings.TrimSpace(spec.IdempotencyKey),
		ApprovalHeader: strings.TrimSpace(spec.ApprovalValue),
	}
	res, err := invoke(ctx, meta)
	if err != nil {
		status := res.StatusCode
		var apiErr *client.VigoStatusError
		if errors.As(err, &apiErr) {
			status = apiErr.StatusCode
		}
		return g.recordDeny(spec, p, am, status, err), nil, nil
	}
	return g.recordAllow(spec, p, am, res), nil, nil
}

func (g *Gateway) writeAudit(rec audit.Record) error {
	err := g.Audit.Log(rec)
	if err == nil {
		return nil
	}
	g.Metrics.AuditErrorsTotal.Add(1)
	entry, _ := json.Marshal(map[string]any{
		"level":    fieldError,
		"msg":      "audit log persistence failed",
		fieldTool:  rec.Tool,
		"tier":     rec.Tier,
		"decision": rec.Decision,
		"tenant":   rec.TenantID,
		fieldError: err.Error(),
	})
	_, _ = fmt.Fprintf(os.Stderr, "%s\n", entry)
	return err
}

func (g *Gateway) recordDeny(spec callSpec, p auth.Principal, am callAuditMeta, status int, err error) *mcp.CallToolResult {
	g.Metrics.ToolDenialsTotal.Add(1)
	errMsg := client.TruncateText(err.Error(), maxAuditErrorBytes)
	_ = g.writeAudit(audit.Record{
		CallerID:       firstNonEmpty(p.ClientID, p.Subject),
		TenantID:       p.TenantID,
		Tool:           spec.Tool,
		Tier:           spec.Tier,
		ResourceID:     spec.ResourceID,
		JobID:          am.jobID,
		StoryID:        am.storyID,
		Traceparent:    am.traceparent,
		PlanHash:       spec.PlanHash,
		IdempotencyKey: spec.IdempotencyKey,
		Decision:       audit.DecisionDeny,
		HTTPStatus:     status,
		DurationMS:     time.Since(am.start).Milliseconds(),
		Error:          errMsg,
	})
	payload, _ := json.Marshal(map[string]any{
		fieldError:    errMsg,
		"http_status": status,
		fieldTool:     spec.Tool,
	})
	clamped := clamp.ClampJSON(payload, g.MaxResponseBytes)
	if clamped.Truncated {
		g.Metrics.ClampedTotal.Add(1)
	}
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: string(clamped.Body)}},
	}
}

func (g *Gateway) recordAllow(spec callSpec, p auth.Principal, am callAuditMeta, res client.Response) *mcp.CallToolResult {
	clamped := clamp.ClampJSON(res.Body, g.MaxResponseBytes)
	if clamped.Truncated {
		g.Metrics.ClampedTotal.Add(1)
	}
	auditErr := g.writeAudit(audit.Record{
		CallerID:       firstNonEmpty(p.ClientID, p.Subject),
		TenantID:       p.TenantID,
		Tool:           spec.Tool,
		Tier:           spec.Tier,
		ResourceID:     spec.ResourceID,
		JobID:          am.jobID,
		StoryID:        am.storyID,
		Traceparent:    am.traceparent,
		PlanHash:       spec.PlanHash,
		IdempotencyKey: spec.IdempotencyKey,
		Decision:       audit.DecisionAllow,
		HTTPStatus:     res.StatusCode,
		DurationMS:     time.Since(am.start).Milliseconds(),
		OriginalBytes:  clamped.OriginalBytes,
		ReturnedBytes:  clamped.ReturnedBytes,
		ClampedBytes:   clamped.OmittedBytes,
		Truncated:      clamped.Truncated,
	})
	if auditErr != nil && spec.Tier >= tierOperate {
		g.Metrics.ToolDenialsTotal.Add(1)
		payload, _ := json.Marshal(map[string]any{
			fieldError:    "audit persistence failed on mutating operation (fail-closed)",
			"http_status": http.StatusInternalServerError,
			fieldTool:     spec.Tool,
		})
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{Text: string(payload)}},
		}
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(clamped.Body)}},
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return strings.TrimSpace(b)
}
