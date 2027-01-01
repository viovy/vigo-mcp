package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/viovy/vigo-mcp/internal/auth"
	"github.com/viovy/vigo-mcp/internal/client"
)

const (
	fieldClusterID      = "cluster_id"
	fieldAction         = "action"
	fieldActionID       = "action_id"
	fieldParameters     = "parameters"
	fieldLayer          = "layer"
	fieldPlanHash       = "plan_hash"
	fieldIdempotencyKey = "idempotency_key"
	fieldDryRun         = "dry_run"
	fieldEvidence       = "evidence"
	serviceNameVigoMCP  = "vigo-mcp"

	toolFindingReport        = "vigo_finding_report"
	ceSourceVigoMCP          = "urn:viovy:vigo-mcp"
	ceTypeFindingReport      = "io.viovy.vigo.finding.reported"
	ceTypeAlertFiring        = "io.viovy.vigo.alert.firing"
	ceTypeAlertResolved      = "io.viovy.vigo.alert.resolved"
	ceTypeDriftDetected      = "io.viovy.vigo.drift.detected"
	findingKindDefault       = "monitoring.finding"
	findingKindAlertFiring   = "alert.firing"
	findingKindAlertResolved = "alert.resolved"
	findingKindDriftDetected = "drift.detected"
	errMissingSummary        = "summary is required for vigo_finding_report"
	errInvalidFindingKind    = "finding_type must be one of monitoring.finding, alert.firing, alert.resolved, drift.detected"
)

// CommonArgs holds optional tenant and audit correlation metadata shared by tools.
type CommonArgs struct {
	TenantID string `json:"tenant_id,omitempty" jsonschema:"Optional tenant ID; must match authenticated caller tenant."`
	StoryID  string `json:"story_id,omitempty" jsonschema:"Optional governing story ID for audit trail correlation."`
	JobID    string `json:"job_id,omitempty" jsonschema:"Optional execution job ID for audit trail correlation."`
}

// ClusterRefArgs identifies a target cluster for read or cost queries.
type ClusterRefArgs struct {
	CommonArgs
	ClusterID string `json:"cluster_id" jsonschema:"Target ViGo cluster identifier."`
}

// DriftArgs optionally filters GitOps drift status to a single cluster.
type DriftArgs struct {
	CommonArgs
	ClusterID string `json:"cluster_id,omitempty" jsonschema:"Optional cluster ID filter."`
}

// MetricsQueryArgs executes a tenant-scoped PromQL expression via vigo-api.
type MetricsQueryArgs struct {
	CommonArgs
	Query string `json:"query" jsonschema:"PromQL expression evaluated through vigo-api tenant rewriter."`
}

// PlanClusterArgs requests a dry-run lifecycle plan for a cluster.
type PlanClusterArgs struct {
	CommonArgs
	ClusterID string         `json:"cluster_id" jsonschema:"Target cluster identifier."`
	Action    string         `json:"action" jsonschema:"Lifecycle action to plan (apply, scale, upgrade, destroy)."`
	Layer     string         `json:"layer,omitempty" jsonschema:"Optional lifecycle layer."`
	Workers   int            `json:"workers,omitempty" jsonschema:"Optional desired worker count for scale plans."`
	Params    map[string]any `json:"params,omitempty" jsonschema:"Optional extra planning parameters."`
}

// ApplyClusterArgs executes a Tier 2 plan-hash-bound cluster apply.
type ApplyClusterArgs struct {
	CommonArgs
	ClusterID      string `json:"cluster_id" jsonschema:"Target cluster identifier."`
	Layer          string `json:"layer,omitempty" jsonschema:"Optional lifecycle layer."`
	PlanHash       string `json:"plan_hash" jsonschema:"64-char lowercase hex SHA-256 plan_hash returned by vigo_plan_cluster."`
	IdempotencyKey string `json:"idempotency_key" jsonschema:"Unique idempotency key preventing duplicate mutations."`
}

// ScaleClusterArgs executes a Tier 2 plan-hash-bound cluster scale mutation.
type ScaleClusterArgs struct {
	CommonArgs
	ClusterID      string `json:"cluster_id" jsonschema:"Target cluster identifier."`
	Workers        int    `json:"workers" jsonschema:"Desired worker count."`
	PlanHash       string `json:"plan_hash" jsonschema:"64-char lowercase hex SHA-256 plan_hash returned by vigo_plan_cluster."`
	IdempotencyKey string `json:"idempotency_key" jsonschema:"Unique idempotency key preventing duplicate mutations."`
}

// ApproveActionArgs records a Tier 3 human-approved lifecycle action execution.
type ApproveActionArgs struct {
	CommonArgs
	ResourceID     string `json:"resource_id" jsonschema:"Target resource identifier bound to the approval signature."`
	Action         string `json:"action" jsonschema:"Approved Tier 3 action (destroy, failover, apply)."`
	PlanHash       string `json:"plan_hash" jsonschema:"64-char lowercase hex SHA-256 plan_hash bound to the approval."`
	IdempotencyKey string `json:"idempotency_key" jsonschema:"Unique idempotency key."`
	ApprovalToken  string `json:"approval_token" jsonschema:"Single-use HMAC-signed human approval signature."`
}

// DestroyClusterArgs executes a Tier 3 approval-gated cluster destroy.
type DestroyClusterArgs struct {
	CommonArgs
	ClusterID      string `json:"cluster_id" jsonschema:"Target cluster identifier."`
	PlanHash       string `json:"plan_hash" jsonschema:"64-char lowercase hex SHA-256 plan_hash."`
	IdempotencyKey string `json:"idempotency_key" jsonschema:"Unique idempotency key."`
	ApprovalToken  string `json:"approval_token" jsonschema:"Single-use HMAC-signed human approval signature."`
}

// FailoverFederationArgs executes a Tier 3 approval-gated federation failover.
type FailoverFederationArgs struct {
	CommonArgs
	FederationID   string `json:"federation_id" jsonschema:"Target federation identifier."`
	TargetCluster  string `json:"target_cluster,omitempty" jsonschema:"Optional failover target cluster ID."`
	Reason         string `json:"reason,omitempty" jsonschema:"Operator rationale for failover."`
	IdempotencyKey string `json:"idempotency_key" jsonschema:"Unique idempotency key."`
	ApprovalToken  string `json:"approval_token" jsonschema:"Single-use HMAC-signed human approval signature."`
}

// FindingReportArgs submits a monitoring finding (alert, drift, health, or
// review observation) to the iazio factory remediation webhook as a signed
// ViGo CloudEvent.
type FindingReportArgs struct {
	CommonArgs
	ClusterID        string         `json:"cluster_id,omitempty" jsonschema:"Optional target ViGo cluster identifier."`
	FindingType      string         `json:"finding_type,omitempty" jsonschema:"Optional finding kind: monitoring.finding (default), alert.firing, alert.resolved, drift.detected."`
	ErrorCode        string         `json:"error_code,omitempty" jsonschema:"Optional finding/error code."`
	FailureCategory  string         `json:"failure_category,omitempty" jsonschema:"Optional failure category."`
	Severity         string         `json:"severity,omitempty" jsonschema:"Optional severity (critical, error, warning, info)."`
	Summary          string         `json:"summary" jsonschema:"Concise monitoring finding summary."`
	ErrorText        string         `json:"error_text,omitempty" jsonschema:"Optional detailed finding text."`
	Service          string         `json:"service,omitempty" jsonschema:"Optional originating service name."`
	Repo             string         `json:"repo,omitempty" jsonschema:"Optional repository name."`
	Submodule        string         `json:"submodule,omitempty" jsonschema:"Optional target submodule for remediation."`
	HostID           string         `json:"host_id,omitempty" jsonschema:"Optional host identifier."`
	IdempotencyKey   string         `json:"idempotency_key,omitempty" jsonschema:"Required idempotency key (or fingerprint fallback) preventing duplicate findings and webhook delivery."`
	Fingerprint      string         `json:"fingerprint,omitempty" jsonschema:"Optional stable dedupe fingerprint; used as idempotency_key fallback when idempotency_key is omitted."`
	IssueActionClass string         `json:"issue_action_class,omitempty" jsonschema:"Optional action class (AUTO_REMEDIATE_IN_FLOW, SPAWN_DEPENDENCY_STORY, PAUSE_AWAITING_HUMAN, OBSERVE)."`
	Evidence         map[string]any `json:"evidence,omitempty" jsonschema:"Optional structured evidence object."`
}

// ExtensionRefArgs identifies a registered ViGo AppPlugin v2 extension.
type ExtensionRefArgs struct {
	CommonArgs
	ExtensionID string `json:"extension_id" jsonschema:"Target extension or AppPlugin v2 identifier."`
}

// PlanExtensionActionArgs requests a dry-run AppPlugin v2 action plan and plan_hash.
type PlanExtensionActionArgs struct {
	CommonArgs
	ExtensionID string         `json:"extension_id" jsonschema:"Target extension or AppPlugin v2 identifier."`
	ActionID    string         `json:"action_id" jsonschema:"Extension action identifier to plan."`
	Parameters  map[string]any `json:"parameters,omitempty" jsonschema:"Optional action parameters."`
}

// ExecuteExtensionActionArgs executes a Tier 2/3 plan-hash-bound AppPlugin v2 remediation action.
type ExecuteExtensionActionArgs struct {
	CommonArgs
	ExtensionID    string         `json:"extension_id" jsonschema:"Target extension or AppPlugin v2 identifier."`
	ActionID       string         `json:"action_id" jsonschema:"Extension action identifier to execute."`
	Tier           int            `json:"tier,omitempty" jsonschema:"Optional execution tier (>=3 enforces vigo:admin and approval_token)."`
	Parameters     map[string]any `json:"parameters,omitempty" jsonschema:"Optional action parameters."`
	PlanHash       string         `json:"plan_hash" jsonschema:"64-char lowercase hex SHA-256 plan_hash returned by vigo_extension_plan."`
	IdempotencyKey string         `json:"idempotency_key" jsonschema:"Unique idempotency key preventing duplicate mutations."`
	ApprovalToken  string         `json:"approval_token,omitempty" jsonschema:"Single-use HMAC-signed human approval signature (required for Tier 3)."`
}

func (g *Gateway) registerTools(srv *mcp.Server) {
	g.registerReadTools(srv)
	g.registerMutateTools(srv)
	g.registerExtensionTools(srv)
}

func (g *Gateway) registerReadTools(srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_topology_get",
		Description: "Tier 0 (vigo:read): Fetch tenant-scoped clusters, solutions, infrastructures, and applications from vigo-api.",
	}, g.handleTopologyGet)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_health_get",
		Description: "Tier 0 (vigo:read): Fetch observability health and Prometheus targets from vigo-api.",
	}, g.handleHealthGet)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_drift_list",
		Description: "Tier 0 (vigo:read): List GitOps sync-state and drift status for one or all tenant clusters.",
	}, g.handleDriftList)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_alerts_list",
		Description: "Tier 0 (vigo:read): List normalized tenant-scoped Alertmanager alerts via vigo-api.",
	}, g.handleAlertsList)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_metrics_query",
		Description: "Tier 0 (vigo:read): Execute a tenant-scoped PromQL query via vigo-api.",
	}, g.handleMetricsQuery)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_cost_cap_get",
		Description: "Tier 0 (vigo:read): Inspect cluster metadata, design, and cost-cap policies.",
	}, g.handleCostCapGet)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_plan_cluster",
		Description: "Tier 1 (vigo:plan): Run a dry-run lifecycle plan and return its SHA-256 plan_hash.",
	}, g.handlePlanCluster)
}

func (g *Gateway) registerMutateTools(srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_apply_cluster",
		Description: "Tier 2 (vigo:operate): Apply a cluster lifecycle change bound to a verified plan_hash and idempotency_key.",
	}, g.handleApplyCluster)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_scale_cluster",
		Description: "Tier 2 (vigo:operate): Scale cluster workers bound to a verified plan_hash and idempotency_key.",
	}, g.handleScaleCluster)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_approve_action",
		Description: "Tier 3 (vigo:admin): Execute a human-approved action carrying a single-use approval_token and plan_hash.",
	}, g.handleApproveAction)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_destroy_cluster",
		Description: "Tier 3 (vigo:admin): Destroy a cluster (requires approval_token, plan_hash, and idempotency_key).",
	}, g.handleDestroyCluster)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vigo_failover_federation",
		Description: "Tier 3 (vigo:admin): Trigger federation failover (requires approval_token and idempotency_key).",
	}, g.handleFailoverFederation)

	mcp.AddTool(srv, &mcp.Tool{
		Name:        toolFindingReport,
		Description: "Tier 2 (vigo:operate): Report a monitoring finding as a signed ViGo CloudEvent to the iazio factory remediation webhook.",
	}, g.handleFindingReport)
}

func addMCPTool[In any](srv *mcp.Server, name, desc string, handler mcp.ToolHandlerFor[In, any]) {
	mcp.AddTool(srv, &mcp.Tool{Name: name, Description: desc}, handler)
}

func (g *Gateway) registerExtensionTools(srv *mcp.Server) {
	addMCPTool(srv, "vigo_extension_list", "Tier 0 (vigo:read): List registered platform extensions and AppPlugin v2 plugins.", g.handleExtensionList)
	addMCPTool(srv, "vigo_extension_report", "Tier 0 (vigo:read): Collect a clamped audit and health report for an AppPlugin v2 extension.", g.handleExtensionReport)
	addMCPTool(srv, "vigo_extension_plan", "Tier 1 (vigo:plan): Run a dry-run AppPlugin v2 action plan and return its SHA-256 plan_hash.", g.handleExtensionPlan)
	addMCPTool(srv, "vigo_extension_execute", "Tier 2/3 (vigo:operate or vigo:admin): Execute a plan-hash-bound AppPlugin v2 action.", g.handleExtensionExecute)
	addMCPTool(srv, "vigo_extension_outcomes", "Tier 0 (vigo:read): List clamped remediation outcome history and promotion candidates for an extension.", g.handleExtensionOutcomes)
}

func (g *Gateway) handleTopologyGet(ctx context.Context, _ *mcp.CallToolRequest, args CommonArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_topology_get", Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, g.Client.GetTopology)
}

func (g *Gateway) handleHealthGet(ctx context.Context, _ *mcp.CallToolRequest, args CommonArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_health_get", Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, g.Client.GetHealth)
}

func (g *Gateway) handleDriftList(ctx context.Context, _ *mcp.CallToolRequest, args DriftArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_drift_list", Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, ResourceID: args.ClusterID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.ClusterID) != "" {
			if err := client.ValidateResourceID(args.ClusterID); err != nil {
				return client.Response{StatusCode: http.StatusBadRequest}, err
			}
		}
		return g.Client.GetDrift(c, args.ClusterID, meta)
	})
}

func (g *Gateway) handleAlertsList(ctx context.Context, _ *mcp.CallToolRequest, args CommonArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_alerts_list", Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, g.Client.ListAlerts)
}

func (g *Gateway) handleMetricsQuery(ctx context.Context, _ *mcp.CallToolRequest, args MetricsQueryArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_metrics_query", Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.Query) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingQuery)
		}
		return g.Client.QueryMetrics(c, args.Query, meta)
	})
}

func (g *Gateway) handleCostCapGet(ctx context.Context, _ *mcp.CallToolRequest, args ClusterRefArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_cost_cap_get", Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, ResourceID: args.ClusterID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.ClusterID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingClusterID)
		}
		if err := client.ValidateResourceID(args.ClusterID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		return g.Client.GetCostCap(c, args.ClusterID, meta)
	})
}

func (g *Gateway) handlePlanCluster(ctx context.Context, _ *mcp.CallToolRequest, args PlanClusterArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_plan_cluster", Tier: tierPlan, RequiredScope: auth.ScopePlan, TenantOverride: args.TenantID, ResourceID: args.ClusterID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.ClusterID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingClusterID)
		}
		if err := client.ValidateResourceID(args.ClusterID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		if strings.TrimSpace(args.Action) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingAction)
		}
		// Merge caller-supplied extra params first so canonical fields cannot be polluted.
		payload := make(map[string]any, len(args.Params)+5)
		for k, v := range args.Params {
			payload[k] = v
		}
		payload[fieldClusterID] = strings.TrimSpace(args.ClusterID)
		payload[fieldAction] = strings.TrimSpace(args.Action)
		payload[fieldDryRun] = true
		if args.Layer != "" {
			payload[fieldLayer] = strings.TrimSpace(args.Layer)
		}
		if args.Workers > 0 {
			payload["workers"] = args.Workers
		}
		return g.Client.PlanCluster(c, payload, meta)
	})
}

func (g *Gateway) handleApplyCluster(ctx context.Context, _ *mcp.CallToolRequest, args ApplyClusterArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{
		Tool:           "vigo_apply_cluster",
		Tier:           tierOperate,
		RequiredScope:  auth.ScopeOperate,
		TenantOverride: args.TenantID,
		ResourceID:     args.ClusterID,
		PlanHash:       args.PlanHash,
		IdempotencyKey: args.IdempotencyKey,
		StoryID:        args.StoryID,
		JobID:          args.JobID,
		RequirePlan:    true,
		RequireIdem:    true,
	}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.ClusterID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingClusterID)
		}
		if err := client.ValidateResourceID(args.ClusterID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		payload := map[string]any{
			fieldClusterID:      strings.TrimSpace(args.ClusterID),
			fieldAction:         "apply",
			fieldPlanHash:       strings.TrimSpace(args.PlanHash),
			fieldIdempotencyKey: strings.TrimSpace(args.IdempotencyKey),
		}
		if args.Layer != "" {
			payload[fieldLayer] = strings.TrimSpace(args.Layer)
		}
		return g.Client.RunClusterAction(c, payload, meta)
	})
}

func (g *Gateway) handleScaleCluster(ctx context.Context, _ *mcp.CallToolRequest, args ScaleClusterArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{
		Tool:           "vigo_scale_cluster",
		Tier:           tierOperate,
		RequiredScope:  auth.ScopeOperate,
		TenantOverride: args.TenantID,
		ResourceID:     args.ClusterID,
		PlanHash:       args.PlanHash,
		IdempotencyKey: args.IdempotencyKey,
		StoryID:        args.StoryID,
		JobID:          args.JobID,
		RequirePlan:    true,
		RequireIdem:    true,
	}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.ClusterID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingClusterID)
		}
		if err := client.ValidateResourceID(args.ClusterID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		if args.Workers <= 0 {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New("workers must be > 0")
		}
		payload := map[string]any{
			fieldClusterID:      strings.TrimSpace(args.ClusterID),
			fieldAction:         "scale",
			"workers":           args.Workers,
			fieldPlanHash:       strings.TrimSpace(args.PlanHash),
			fieldIdempotencyKey: strings.TrimSpace(args.IdempotencyKey),
		}
		return g.Client.RunClusterAction(c, payload, meta)
	})
}

func (g *Gateway) handleApproveAction(ctx context.Context, _ *mcp.CallToolRequest, args ApproveActionArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{
		Tool:           "vigo_approve_action",
		Tier:           tierAdmin,
		RequiredScope:  auth.ScopeAdmin,
		TenantOverride: args.TenantID,
		ResourceID:     args.ResourceID,
		PlanHash:       args.PlanHash,
		IdempotencyKey: args.IdempotencyKey,
		ApprovalValue:  args.ApprovalToken,
		StoryID:        args.StoryID,
		JobID:          args.JobID,
		RequirePlan:    true,
		RequireIdem:    true,
		RequireApprove: true,
	}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.ResourceID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New("resource_id is required")
		}
		if err := client.ValidateResourceID(args.ResourceID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		if strings.TrimSpace(args.Action) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingAction)
		}
		payload := map[string]any{
			fieldClusterID:      strings.TrimSpace(args.ResourceID),
			fieldAction:         strings.TrimSpace(args.Action),
			fieldPlanHash:       strings.TrimSpace(args.PlanHash),
			fieldIdempotencyKey: strings.TrimSpace(args.IdempotencyKey),
			"approved":          true,
		}
		return g.Client.RunClusterAction(c, payload, meta)
	})
}

func (g *Gateway) handleDestroyCluster(ctx context.Context, _ *mcp.CallToolRequest, args DestroyClusterArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{
		Tool:           "vigo_destroy_cluster",
		Tier:           tierAdmin,
		RequiredScope:  auth.ScopeAdmin,
		TenantOverride: args.TenantID,
		ResourceID:     args.ClusterID,
		PlanHash:       args.PlanHash,
		IdempotencyKey: args.IdempotencyKey,
		ApprovalValue:  args.ApprovalToken,
		StoryID:        args.StoryID,
		JobID:          args.JobID,
		RequirePlan:    true,
		RequireIdem:    true,
		RequireApprove: true,
	}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.ClusterID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingClusterID)
		}
		if err := client.ValidateResourceID(args.ClusterID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		return g.Client.DestroyCluster(c, args.ClusterID, meta)
	})
}

func (g *Gateway) handleFailoverFederation(ctx context.Context, _ *mcp.CallToolRequest, args FailoverFederationArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{
		Tool:           "vigo_failover_federation",
		Tier:           tierAdmin,
		RequiredScope:  auth.ScopeAdmin,
		TenantOverride: args.TenantID,
		ResourceID:     args.FederationID,
		IdempotencyKey: args.IdempotencyKey,
		ApprovalValue:  args.ApprovalToken,
		StoryID:        args.StoryID,
		JobID:          args.JobID,
		RequireIdem:    true,
		RequireApprove: true,
	}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if strings.TrimSpace(args.FederationID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingFedID)
		}
		if err := client.ValidateResourceID(args.FederationID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		payload := map[string]any{
			fieldIdempotencyKey: strings.TrimSpace(args.IdempotencyKey),
		}
		if args.TargetCluster != "" {
			payload["target_cluster"] = strings.TrimSpace(args.TargetCluster)
		}
		if args.Reason != "" {
			payload["reason"] = strings.TrimSpace(args.Reason)
		}
		return g.Client.FailoverFederation(c, args.FederationID, payload, meta)
	})
}

func findingEventType(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", findingKindDefault:
		return ceTypeFindingReport, nil
	case findingKindAlertFiring:
		return ceTypeAlertFiring, nil
	case findingKindAlertResolved:
		return ceTypeAlertResolved, nil
	case findingKindDriftDetected:
		return ceTypeDriftDetected, nil
	case ceTypeFindingReport, ceTypeAlertFiring, ceTypeAlertResolved, ceTypeDriftDetected:
		return strings.ToLower(strings.TrimSpace(raw)), nil
	default:
		return "", errors.New(errInvalidFindingKind)
	}
}

func newCloudEventID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate cloudevent id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func clampSubject(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) > 120 {
		return trimmed[:120]
	}
	return trimmed
}

func (g *Gateway) handleFindingReport(ctx context.Context, _ *mcp.CallToolRequest, args FindingReportArgs) (*mcp.CallToolResult, any, error) {
	idempotencyKey := strings.TrimSpace(args.IdempotencyKey)
	if idempotencyKey == "" {
		idempotencyKey = strings.TrimSpace(args.Fingerprint)
	}
	spec := callSpec{
		Tool:           toolFindingReport,
		Tier:           tierOperate,
		RequiredScope:  auth.ScopeOperate,
		TenantOverride: args.TenantID,
		ResourceID:     strings.TrimSpace(args.ClusterID),
		IdempotencyKey: idempotencyKey,
		StoryID:        args.StoryID,
		JobID:          args.JobID,
		RequireIdem:    true,
	}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		summary := strings.TrimSpace(args.Summary)
		if summary == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingSummary)
		}
		eventType, err := findingEventType(args.FindingType)
		if err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		eventID, err := newCloudEventID()
		if err != nil {
			return client.Response{}, err
		}
		tenantID := firstNonEmpty(args.TenantID, meta.Principal.TenantID)
		storyID := firstNonEmpty(args.StoryID, meta.Principal.StoryID)
		jobID := firstNonEmpty(args.JobID, meta.Principal.JobID)
		data := map[string]any{
			"summary":            summary,
			"finding_type":       firstNonEmpty(args.FindingType, findingKindDefault),
			"error_code":         strings.TrimSpace(args.ErrorCode),
			"failure_category":   strings.TrimSpace(args.FailureCategory),
			"severity":           strings.TrimSpace(args.Severity),
			"error_text":         strings.TrimSpace(args.ErrorText),
			"service":            strings.TrimSpace(args.Service),
			"repo":               strings.TrimSpace(args.Repo),
			"submodule":          strings.TrimSpace(args.Submodule),
			"host_id":            strings.TrimSpace(args.HostID),
			fieldClusterID:       strings.TrimSpace(args.ClusterID),
			"fingerprint":        strings.TrimSpace(args.Fingerprint),
			"issue_action_class": strings.TrimSpace(args.IssueActionClass),
			"story_id":           storyID,
			"job_id":             jobID,
			"tenant_id":          tenantID,
		}
		if len(args.Evidence) > 0 {
			data[fieldEvidence] = args.Evidence
		}
		subject := clampSubject(firstNonEmpty(args.ClusterID, summary))
		ev := client.CloudEvent{
			SpecVersion:    "1.0",
			ID:             eventID,
			Source:         ceSourceVigoMCP,
			Type:           eventType,
			Subject:        subject,
			TenantID:       tenantID,
			Traceparent:    meta.Traceparent,
			IdempotencyKey: meta.IdempotencyKey,
			Time:           time.Now().UTC().Format(time.RFC3339),
			Data:           data,
		}
		return g.Client.ReportFinding(c, ev)
	})
}

func validateExtensionID(id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New(errMissingExtensionID)
	}
	return client.ValidateResourceID(id)
}

func (g *Gateway) handleExtensionList(ctx context.Context, _ *mcp.CallToolRequest, args CommonArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_extension_list", Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, g.Client.ListExtensions)
}

func (g *Gateway) executeExtensionRead(
	ctx context.Context,
	toolName string,
	args ExtensionRefArgs,
	call func(context.Context, string, client.CallMeta) (client.Response, error),
) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: toolName, Tier: tierRead, RequiredScope: auth.ScopeRead, TenantOverride: args.TenantID, ResourceID: args.ExtensionID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if err := validateExtensionID(args.ExtensionID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		return call(c, args.ExtensionID, meta)
	})
}

func (g *Gateway) handleExtensionReport(ctx context.Context, _ *mcp.CallToolRequest, args ExtensionRefArgs) (*mcp.CallToolResult, any, error) {
	return g.executeExtensionRead(ctx, "vigo_extension_report", args, g.Client.GetExtensionReport)
}

func (g *Gateway) handleExtensionPlan(ctx context.Context, _ *mcp.CallToolRequest, args PlanExtensionActionArgs) (*mcp.CallToolResult, any, error) {
	spec := callSpec{Tool: "vigo_extension_plan", Tier: tierPlan, RequiredScope: auth.ScopePlan, TenantOverride: args.TenantID, ResourceID: args.ExtensionID, StoryID: args.StoryID, JobID: args.JobID}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if err := validateExtensionID(args.ExtensionID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		if strings.TrimSpace(args.ActionID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingActionID)
		}
		payload := map[string]any{
			fieldActionID: strings.TrimSpace(args.ActionID),
			fieldDryRun:   true,
		}
		if len(args.Parameters) > 0 {
			payload[fieldParameters] = args.Parameters
		}
		return g.Client.PlanExtensionAction(c, args.ExtensionID, payload, meta)
	})
}

// deriveExtensionActionTier fetches the authoritative extension descriptor from vigo-api
// and fails closed to tierAdmin if lookup fails or the extension/action cannot be resolved.
func (g *Gateway) deriveExtensionActionTier(ctx context.Context, meta client.CallMeta, extensionID, actionID string) int {
	res, err := g.Client.ListExtensions(ctx, meta)
	if err != nil {
		return tierAdmin
	}
	var exts []struct {
		ID      string `json:"id"`
		Actions []struct {
			ID              string `json:"id"`
			Tier            int    `json:"tier"`
			ConfirmRequired bool   `json:"confirm_required"`
		} `json:"actions"`
	}
	if err := json.Unmarshal(res.Body, &exts); err != nil {
		return tierAdmin
	}
	targetExt := strings.TrimSpace(extensionID)
	targetAct := strings.TrimSpace(actionID)
	for _, ex := range exts {
		if ex.ID != targetExt {
			continue
		}
		for _, act := range ex.Actions {
			if act.ID != targetAct {
				continue
			}
			if act.Tier >= tierAdmin || act.ConfirmRequired {
				return tierAdmin
			}
			return tierOperate
		}
	}
	return tierAdmin
}

func (g *Gateway) handleExtensionExecute(ctx context.Context, _ *mcp.CallToolRequest, args ExecuteExtensionActionArgs) (*mcp.CallToolResult, any, error) {
	// Fail closed: start at tierAdmin and only relax to tierOperate when the authoritative descriptor confirms it.
	tier := tierAdmin
	if p, err := g.resolvePrincipal(ctx); err == nil {
		if validateExtensionID(args.ExtensionID) == nil && strings.TrimSpace(args.ActionID) != "" {
			meta := client.CallMeta{Principal: p, Traceparent: auth.TraceparentFromContext(ctx)}
			tier = g.deriveExtensionActionTier(ctx, meta, args.ExtensionID, args.ActionID)
		}
	}
	if args.Tier > tier {
		tier = args.Tier
	}
	scope := auth.ScopeOperate
	requireApprove := false
	if tier >= tierAdmin {
		tier = tierAdmin
		scope = auth.ScopeAdmin
		requireApprove = true
	}
	spec := callSpec{
		Tool:           "vigo_extension_execute",
		Tier:           tier,
		RequiredScope:  scope,
		TenantOverride: args.TenantID,
		ResourceID:     args.ExtensionID,
		PlanHash:       args.PlanHash,
		IdempotencyKey: args.IdempotencyKey,
		ApprovalValue:  args.ApprovalToken,
		StoryID:        args.StoryID,
		JobID:          args.JobID,
		RequirePlan:    true,
		RequireIdem:    true,
		RequireApprove: requireApprove,
	}
	return g.executeTool(ctx, spec, func(c context.Context, meta client.CallMeta) (client.Response, error) {
		if err := validateExtensionID(args.ExtensionID); err != nil {
			return client.Response{StatusCode: http.StatusBadRequest}, err
		}
		if strings.TrimSpace(args.ActionID) == "" {
			return client.Response{StatusCode: http.StatusBadRequest}, errors.New(errMissingActionID)
		}
		payload := map[string]any{
			fieldActionID:       strings.TrimSpace(args.ActionID),
			fieldPlanHash:       strings.TrimSpace(args.PlanHash),
			fieldIdempotencyKey: strings.TrimSpace(args.IdempotencyKey),
		}
		if len(args.Parameters) > 0 {
			payload[fieldParameters] = args.Parameters
		}
		return g.Client.ExecuteExtensionAction(c, args.ExtensionID, payload, meta)
	})
}

func (g *Gateway) handleExtensionOutcomes(ctx context.Context, _ *mcp.CallToolRequest, args ExtensionRefArgs) (*mcp.CallToolResult, any, error) {
	return g.executeExtensionRead(ctx, "vigo_extension_outcomes", args, g.Client.ListExtensionOutcomes)
}
