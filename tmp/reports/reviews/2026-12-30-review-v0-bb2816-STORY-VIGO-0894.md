---
git_head_sha: 0a7fb0ab3f0703128dd5b398da59c587fae61c6e
tree_sha: f5f4f14c00c0b1b612609786b60173b97d91b604
transcript_path: /home/romeo/.gemini/antigravity-cli/brain/42f0ee0f-1020-4641-a05b-61897f87ab8c/.system_generated/logs/transcript.jsonl
transcript_sha256: a8878ba553d87aa841681b04785ba469d6d4364598a76b8beea271c410a32d48
fallback_reason: "agy/gemini-4-carbon-high -> agy/gemini-4-carbon-medium (broker:enabled)"
scheme_iteration: 0
version: 1.0.0
story_id: STORY-VIGO-0894
git_tree_sha: f5f4f14c00c0b1b612609786b60173b97d91b604
verdict: FIX_REQUIRED
date: 2026-12-30
tool: agy
model: gemini-4-carbon-medium
prompt_profile: architecture_deep
kind: fixed
review_axis: spec
story_path: "api://stories/STORY-VIGO-0894"
story_slug: story-vigo-0894
story_status: in_progress
requested_tool: agy
requested_model: gemini-4-carbon-high
used_fallback: true
conversation_id: 42f0ee0f-1020-4641-a05b-61897f87ab8c
spec_verdict: FAIL
---





# Adversarial Spec Conformance Review — STORY-VIGO-0894 (v0)

## 1. Executive Summary & Risk Assessment

- **Repository Under Review**: `vigo-mcp` (`github.com/viovy/vigo-mcp`)
- **Critic Axis**: Spec Conformance Critic (`architecture_deep`, `fortress-3pass`)
- **Verdict**: `FIX_REQUIRED` (`spec_verdict: FAIL`)
- **Blast Radius & Architecture Summary**: `vigo-mcp` introduces a clean-room, OSS-clean Go MCP gateway (`go.mod` imports only `github.com/modelcontextprotocol/go-sdk` and `golang.org/x/oauth2`) supporting both Streamable HTTP (`internal/remoteserver/server.go`) and stdio (`cmd/vigo-mcp/main.go`). It enforces Hydra OAuth2 token introspection and M2M client segregation (`vigo-mcp-m2m`, rejecting `VIGO_API_TOKEN` and non-segregated clients such as `iazio-mcp-gemini`), 4-tier tool authorization (`vigo:read`, `vigo:plan`, `vigo:operate`, `vigo:admin`), 64-hex SHA-256 `plan_hash` binding for Tier 2/3 cluster mutations, `X-Vigo-Approval-Token` human approval enforcement for Tier 3 operations, UTF-8-safe JSON byte-budget clamping (`internal/clamp/clamp.go`), immutable structured audit logging (`internal/audit/audit.go`), and deterministic E2E tests (`internal/e2e/e2e_test.go`).
- **Blocking Spec Defect (`F1`)**: Acceptance Criterion 1 explicitly requires creating `viovy/vigo-mcp` with `(Streamable HTTP + stdio, Dockerfile, Jenkinsfile, independent CI/deploy)`. While `Dockerfile` is present at the repository root, `Jenkinsfile` does not exist on disk (`/home/romeo/work/meta-repo-02/vigo-mcp/Jenkinsfile`), leaving independent Jenkins CI/deploy unimplemented in `vigo-mcp`.

### Agentic Threat Modeling Verification (STORY-GOV-2230 — New MCP Server Surface)

| Framework / Control | Assessment in `vigo-mcp` | Evidence |
|---|---|---|
| OWASP AA-01 / AA-02 (Prompt Injection & Tool Misuse / Excessive Agency) | Mitigated: strict 4-tier scope separation (`vigo:read`, `vigo:plan`, `vigo:operate`, `vigo:admin`); mutations require `idempotency_key` and 64-hex SHA-256 `plan_hash` (`hex64Pattern`), preventing unreviewed arbitrary apply/scale execution. | `internal/mcp/server.go:81-119`, `internal/mcp/tools.go:250-391` |
| OWASP AA-03 / Confused Deputy & Identity Segregation | Mitigated: `IsForbiddenClientID` blocks non-`vigo-mcp` Hydra clients (e.g., `iazio-mcp-gemini`), `ProhibitedStaticAuthEnv` (`VIGO_API_TOKEN`) is rejected, and `TenantOverride != p.TenantID` fails closed with `DENY` audit record. | `internal/config/config.go:22-24`, `internal/mcp/server.go:100-109`, `internal/e2e/e2e_test.go:97-105` |
| OWASP AA-04 / Human-in-the-Loop Bypass (Destructive Actions) | Mitigated: Tier 3 actions (`vigo_approve_action`, `vigo_destroy_cluster`, `vigo_failover_federation`) require `RequireApprove: true` and propagate `X-Vigo-Approval-Token` (`ApprovalHeaderName`) to `vigo-api`. | `internal/auth/auth.go:26-29`, `internal/mcp/server.go:116-151`, `internal/mcp/tools.go:305-391` |
| OWASP AA-06 / Context Window Flooding & Resource Exhaustion | Mitigated: upstream HTTP reads are bounded (`maxResponseBytes = 4 << 20`) and every MCP tool response is clamped via `clamp.ClampJSON` (`DefaultMaxResponseBytes = 12288`, `MinResponseBytes = 512`). | `internal/client/client.go:19`, `internal/clamp/clamp.go:10-60`, `internal/mcp/server.go:194` |
| MAESTRO / MITRE ATLAS / CoSAI Supply Chain & Auditability | Mitigated: zero direct DB/Docker/kubectl dependencies (`CGO_ENABLED=0`, non-root `uid=10001` Alpine image); every `ALLOW` and `DENY` emits an audit record with `caller_id`, `tenant_id`, `job_id`, `story_id`, `traceparent`, `plan_hash`, and `idempotency_key`. | `Dockerfile:1-28`, `go.mod:1-18`, `internal/audit/audit.go:19-34`, `internal/mcp/server.go:164-214` |

## 2. DoD-to-Disk Verification Table (STORY-GOV-2213)

| Criterion | On-disk evidence (path or symbol) | Status |
|---|---|---|
| AC 1a (`vigo-mcp` in-scope): Create standalone OSS-clean Go submodule `viovy/vigo-mcp` (Streamable HTTP + stdio, `Dockerfile`, `Jenkinsfile`, independent CI/deploy) with dedicated Hydra OAuth2 client `vigo-mcp-m2m` support | `go.mod` (`module github.com/viovy/vigo-mcp`), `cmd/vigo-mcp/main.go` (`runHTTP`, `runStdio`), `internal/remoteserver/server.go` (`NewStreamableHTTPHandler`), `Dockerfile`, `internal/config/config.go` (`DefaultOAuthClientID = "vigo-mcp-m2m"`, `ProhibitedStaticAuthEnv`), `internal/auth/auth.go` (`NewM2MTokenSource`, `Introspect`, `IsForbiddenClientID`); **HOWEVER `/home/romeo/work/meta-repo-02/vigo-mcp/Jenkinsfile` is missing on disk** | NOT MET |
| AC 1b (umbrella & secrets infra): Register `viovy/vigo-mcp` under `vigo` umbrella and provision Hydra OAuth2 client `vigo-mcp-m2m` via `autopilot-secrets-api`/BWS | Delivered in sibling submodules (`vigo`, `home-infra`) per Multi-Submodule Scope Rule | N/A (sibling repo) |
| AC 2: Implement tiered MCP tools strictly against `vigo-api` JSON (topology/health/drift/alerts/PromQL/cost-cap read; plan; apply/scale with `plan_hash`; approve/destroy with human token) with zero direct DB/Docker/kubectl access | `internal/mcp/tools.go` (`handleTopologyGet`, `handleHealthGet`, `handleDriftList`, `handleAlertsList`, `handleMetricsQuery`, `handleCostCapGet`, `handlePlanCluster`, `handleApplyCluster`, `handleScaleCluster`, `handleApproveAction`, `handleDestroyCluster`, `handleFailoverFederation`), `internal/client/client.go` (`GetTopology`, `GetHealth`, `GetDrift`, `ListAlerts`, `QueryMetrics`, `GetCostCap`, `PlanCluster`, `RunClusterAction`, `DestroyCluster`, `FailoverFederation`), `go.mod` (zero DB/Docker/k8s deps) | MET |
| AC 3a (`vigo-mcp` in-scope): Enforce strict MCP response token-budget clamping, immutable audit logging (`caller_id`, `tenant_id`, `job_id`, `story_id`, `traceparent`, `plan_hash`), and `/vigo-mcp` base-path HTTP serving | `internal/clamp/clamp.go` (`ClampJSON`), `internal/audit/audit.go` (`Record` with `CallerID`, `TenantID`, `JobID`, `StoryID`, `Traceparent`, `PlanHash`), `internal/mcp/server.go` (`recordAllow`, `recordDeny`), `internal/config/config.go` (`DefaultBasePath = "/vigo-mcp"`), `internal/remoteserver/server.go` (`normalizedBasePath`) | MET |
| AC 3b (routing & cluster/host manifests): HAProxy `/vigo-mcp` routing with `docker1`/K8s deploy manifests | Delivered in sibling submodules (`home-infra`, `vigo`) per Multi-Submodule Scope Rule | N/A (sibling repo) |
| AC 4: Ship deterministic E2E integration tests with `mock-vigo-api`, `mock-prometheus`, and `mock-alertmanager` covering tenancy, approvals, clamping, and auth segregation | `internal/e2e/e2e_test.go` (`newFixture`: `prom`, `am`, `hydra`, `api`, `gwSrv` covering `tok-tenant-a-*`, `tok-tenant-b-read`, `tok-no-tenant`, `tok-iazio-mcp`, `huge_metric` clamping, and Tier 3 approval flows) | MET |
| AC 5: Implement Phase 2 Docker/Compose substrate adapter in `vigo` so `docker1`/`home-infra` stacks transition cleanly from imperative Ansible/Makefiles into declarative ViGo blueprints | Delivered in sibling submodule `vigo` (`home-infra` companion) per Multi-Submodule Scope Rule | N/A (sibling repo) |

## 3. Findings

### [F1] `obvious` | Severity: `P1` | Rule: `RULE-CRITIC-04` — Missing `Jenkinsfile` required by AC 1 in `vigo-mcp`

- **Location**: `Jenkinsfile:1` (missing file at repository root alongside `Dockerfile:1` and `go.mod:1`)
- **Classification**: `obvious` (missing explicit on-disk deliverable stated verbatim in Acceptance Criterion 1)
- **Trigger / Failure Mode**: Acceptance Criterion 1 specifies: *"Create standalone OSS-clean Go submodule viovy/vigo-mcp (Streamable HTTP + stdio, Dockerfile, Jenkinsfile, independent CI/deploy)..."*. On disk in `vigo-mcp`, `Dockerfile` and the Go module exist, but `Jenkinsfile` was omitted (`/home/romeo/work/meta-repo-02/vigo-mcp/Jenkinsfile` does not exist). Consequently, Jenkins multibranch/pipeline CI cannot discover, test, build, or independently deploy `viovy/vigo-mcp`.
- **Minimal Remediation**: Add an OSS-clean `Jenkinsfile` at the root of `vigo-mcp` that runs Go verification (`go vet ./...`, `go test -race ./...`), builds the container image from `Dockerfile` passing `GIT_VERSION` and `GIT_COMMIT` build args, and defines independent publish/deploy pipeline stages using runtime secret bindings (zero hardcoded secrets or internal-only tokens in source).

```json
{
  "findings": [
    {
      "finding_key": "F1",
      "severity": "P1",
      "category": "spec_conformance",
      "violated_rule_id": "RULE-CRITIC-04",
      "file_path": "Jenkinsfile",
      "start_line": 1,
      "end_line": 1,
      "title": "Missing Jenkinsfile required by AC 1 for standalone viovy/vigo-mcp CI/deploy",
      "description": "Acceptance Criterion 1 explicitly requires creating standalone OSS-clean Go submodule viovy/vigo-mcp with '(Streamable HTTP + stdio, Dockerfile, Jenkinsfile, independent CI/deploy)'. Dockerfile and Go sources are present, but Jenkinsfile does not exist at the root of vigo-mcp (/home/romeo/work/meta-repo-02/vigo-mcp/Jenkinsfile), leaving independent Jenkins CI/deploy unimplemented inside the repository.",
      "remediation": "Create Jenkinsfile at the root of vigo-mcp implementing OSS-clean Go validation (go vet ./..., go test -race ./...), multi-stage Docker image build using Dockerfile (GIT_VERSION, GIT_COMMIT), and independent publish/deploy stages without literal secrets."
    }
  ]
}
```

## 4. Discard Log

| Finding Candidate | Debunk Reason | Evidence |
|---|---|---|
| Pre-review sentinel `SIMPLICITY_DUPLICATE_SHARED_HELPER` on `(APIError).Error() string` | `Error() string` is Go's stdlib `error` interface implementation on `*client.APIError` (used via `errors.As(err, &apiErr)` for HTTP status extraction). Furthermore, AC 1 mandates that `github.com/viovy/vigo-mcp` remain a standalone OSS-clean Go module, so importing private `iazio-core` packages would directly violate AC 1. | `internal/client/client.go:42`, `internal/mcp/server.go:155-158`, `go.mod:1-18` |
| Pre-review sentinel `SIMPLICITY_DUPLICATE_SHARED_HELPER` on `config.LoadFromEnv()` | `viovy-core-go/redissentinel.LoadFromEnv()` parses Redis Sentinel configuration, whereas `vigo-mcp/internal/config.LoadFromEnv()` parses `vigo-mcp` gateway env vars (`VIGO_API_URL`, `HYDRA_ADMIN_URL`, `OAUTH_CLIENT_ID`, `ProhibitedStaticAuthEnv = "VIGO_API_TOKEN"`, clamping byte limits). Only the conventional constructor name overlaps, not reusable logic. | `internal/config/config.go:27-55`, `go.mod:1-18` |
| Missing HAProxy `/vigo-mcp` config, `docker1`/K8s deploy manifests, and Phase 2 Docker/Compose substrate adapter inside `vigo-mcp` | Those deliverables live in sibling story submodules `home-infra` and `vigo`, which are reviewed independently. Under the Multi-Submodule Scope Rule, out-of-scope sibling deliverables must be graded `N/A (sibling repo)` rather than `NOT MET`. | `tmp/reports/review-context-STORY-VIGO-0894-v0-spec.md:23-24`, `internal/config/config.go:15` |

## 5. Readiness Assessment

I would ship `vigo-mcp` after adding the root `Jenkinsfile` required by AC 1 for independent CI/deploy and verifying the repository passes local Phase 3 gates.
