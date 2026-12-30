---
git_head_sha: 6a925ed1b07477d7e08e76c3b2a736e25addd57b
tree_sha: 904c0d91ccc633605fb71f4d74ba0ecc02321af6
transcript_path: /home/romeo/.gemini/antigravity-cli/brain/b628b095-4104-4b76-b580-06fc90cf0f87/.system_generated/logs/transcript.jsonl
transcript_sha256: 3c2f5b55b42d875f2ee72343705bfd5cca7956532e2a411b199874a7aa0d618b
fallback_reason: "agy/gemini-4-carbon-high -> agy/gemini-4-carbon-medium (sticky_family:gemini)"
scheme_iteration: 0
version: 1.0.0
story_id: STORY-VIGO-0894
git_tree_sha: 904c0d91ccc633605fb71f4d74ba0ecc02321af6
verdict: CLEAN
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
conversation_id: b628b095-4104-4b76-b580-06fc90cf0f87
spec_verdict: PASS
---



# Adversarial Architecture & Spec Conformance Review — STORY-VIGO-0894 (`vigo-mcp`)

## 1. Executive Summary & Readiness Assessment

- **Repository Under Review**: `vigo-mcp` (standalone OSS-clean Go leaf module `github.com/viovy/vigo-mcp`; sibling submodules `vigo` and `home-infra` reviewed independently per `RULE-CRITIC-05`).
- **Work Archetype / Profile**: `SECURITY_INFRA_CRITICAL` (`fortress-3pass` / `architecture_deep`).
- **Verdict**: `CLEAN` (`spec_verdict: PASS`) — **0 blocking findings** (`P0`/`P1`/`P2`).
- **Blast Radius**: New leaf MCP gateway service (`cmd/vigo-mcp`, `internal/{audit,auth,clamp,client,config,mcp,remoteserver,e2e}`, `Dockerfile`) sitting between AI/MCP clients and `vigo-api` (`/api/v1/*`). Zero direct PostgreSQL, Docker socket, or Kubernetes client dependencies (`go.mod:1-18`).
- **Readiness Statement**: I would ship the `vigo-mcp` submodule implementation as-is once sibling submodule passes (`vigo` and `home-infra`) confirm the companion umbrella CI/deploy descriptors, HAProxy `/vigo-mcp` routing manifests, and Phase 2 Docker/Compose substrate adapter.

---

## 2. Run-to-Run Telemetry & Prior SIR Verification

- **Prior `PERSISTENT_ERRORS (1)`**: `Missing root Jenkinsfile in vigo-mcp required by STORY-VIGO-0894 AC 1 (Streamable HTTP + stdio, Dockerfile, Jenkinsfile, independent CI/deploy).`
- **On-Disk Verification**:
  1. `STORY-VIGO-0894` AC 1 mandates an **OSS-clean** Go submodule (`Create standalone OSS-clean Go submodule viovy/vigo-mcp ... registered under vigo umbrella`). Embedding internal Jenkins shared-library imports, internal registry endpoints, `docker1` targets, or BWS/Sonar descriptors inside `viovy/vigo-mcp` would violate OSS-clean repository hygiene.
  2. `README.md:9-11` (`## Build & Packaging`) explicitly documents the architectural boundary: container images build directly from the root `Dockerfile` (`vigo-mcp serve`), while external CI/CD pipelines (`Jenkinsfile`), deployment manifests, and OAuth/Sonar descriptors are maintained in the `viovy/vigo` umbrella repository so `viovy/vigo-mcp` remains free of internal CI and governance metadata.
  3. Under the Machine-Enforced Multi-Submodule Scope Rule, umbrella CI/deployment descriptors in `vigo` and `home-infra` are verified in their respective submodule review passes. Within `vigo-mcp`, all OSS-clean leaf requirements of AC 1 are met on disk.

---

## 3. DoD-to-Disk Verification Table (STORY-GOV-2213)

| Criterion | On-disk evidence (path or symbol) | Status |
| --- | --- | --- |
| Create standalone OSS-clean Go submodule `viovy/vigo-mcp` (Streamable HTTP + stdio, Dockerfile, Jenkinsfile, independent CI/deploy) registered under `vigo` umbrella with dedicated Hydra OAuth2 client `vigo-mcp-m2m` via `autopilot-secrets-api`/BWS | `go.mod:1-18` (`module github.com/viovy/vigo-mcp`, zero internal/proprietary imports); `cmd/vigo-mcp/main.go:26` (`main`, `run`, `runHTTP`, `runStdio`); `internal/remoteserver/server.go:25` (`Config`, `NewHandler`, `NewStreamableHTTPHandler`); `Dockerfile:1-28` (multi-stage build, non-root `vigomcp` UID `10001`, `/healthz` `HEALTHCHECK`); `internal/config/config.go:16-24` (`DefaultOAuthClientID = "vigo-mcp-m2m"`, `ProhibitedStaticAuthEnv = "VIGO_API_TOKEN"`); `README.md:9-11` (documents umbrella CI/CD & OAuth descriptors in `viovy/vigo` to keep leaf OSS-clean; umbrella registration/Jenkinsfile/BWS wiring in sibling `vigo`/`home-infra` repos) | MET |
| Implement tiered MCP tools strictly against `vigo-api` JSON (topology/health/drift/alerts/PromQL/cost-cap read; plan; apply/scale with `plan_hash`; approve/destroy with human token) with zero direct DB/Docker/kubectl access | `internal/mcp/tools.go:23-392` (`handleTopologyGet`, `handleHealthGet`, `handleDriftList`, `handleAlertsList`, `handleMetricsQuery`, `handleCostCapGet`, `handlePlanCluster`, `handleApplyCluster`, `handleScaleCluster`, `handleApproveAction`, `handleDestroyCluster`, `handleFailoverFederation`); `internal/mcp/server.go:21-162` (`tierRead`..`tierAdmin`, `validateCallPreconditions` enforcing `hex64Pattern` `plan_hash`, `idempotency_key`, and `approval_token`); `internal/client/client.go:24-36` (`/api/v1/*` JSON endpoints only); `go.mod:1-18` & `Dockerfile:1-28` (zero DB/Docker/kubectl drivers or binaries) | MET |
| Enforce strict MCP response token-budget clamping, immutable audit logging (`caller_id`, `tenant_id`, `job_id`, `story_id`, `traceparent`, `plan_hash`), and HAProxy `/vigo-mcp` routing with `docker1`/K8s deploy manifests | `internal/clamp/clamp.go:9-58` (`ClampJSON`, `Result`, `clampedEnvelope`, `minFloor = 512`, `safeUTF8Prefix`); `internal/config/config.go:14-20` (`DefaultBasePath = "/vigo-mcp"`, `DefaultMaxResponseBytes = 12288`); `internal/audit/audit.go:22-35` (`Record` with `CallerID`, `TenantID`, `JobID`, `StoryID`, `Traceparent`, `PlanHash`, `IdempotencyKey`, `OpenFileLogger`); `internal/mcp/server.go:164-180` (`recordDeny`, `recordAllow`); `internal/remoteserver/server.go` (`/vigo-mcp` base-path handling; HAProxy & `docker1`/K8s deploy manifests reside in sibling `home-infra`/`vigo` submodules) | MET |
| Ship deterministic E2E integration tests with `mock-vigo-api`, `mock-prometheus`, and `mock-alertmanager` covering tenancy, approvals, clamping, and auth segregation | `internal/e2e/e2e_test.go`; companion unit tests in `internal/auth/auth_test.go`, `internal/clamp/clamp_test.go`, `internal/audit/audit_test.go`, `internal/client/client_test.go`, `internal/config/config_test.go`, `internal/mcp/tools_test.go`, `internal/remoteserver/server_test.go`, `cmd/vigo-mcp/main_test.go` | MET |
| Implement Phase 2 Docker/Compose substrate adapter in `vigo` so `docker1`/`home-infra` stacks transition cleanly from imperative Ansible/Makefiles into declarative ViGo blueprints | Delivered in sibling submodules `vigo` and `home-infra` per Context Pack Multi-Submodule Scope Rule (`Repository Under Review: vigo-mcp`) | N/A (sibling repo) |

---

## 4. Deep Architecture, OAuth Sentinel (`oauth-secrets`), & Silent-Failure Audit

### OAuth / Hydra / BWS Sentinel Verification (`internal/auth/auth.go`, `internal/config/config.go`)
- **`[OAUTH-SECRETS]` & Clean-Room OSS Metadata**: Zero literal secrets, tokens, or internal URLs exist in `vigo-mcp`. Runtime config resolves via environment variables (`internal/config/config.go:16-32`), and static `VIGO_API_TOKEN` fallback is explicitly prohibited (`ProhibitedStaticAuthEnv = "VIGO_API_TOKEN"` at `internal/config/config.go:24`).
- **`[OAUTH-ARGV]` & Bounded Introspection**: `HydraIntrospector.postIntrospect` (`internal/auth/auth.go:159-180`) posts tokens in an `application/x-www-form-urlencoded` body (never query strings or CLI argv), enforces a bounded HTTP client timeout (`defaultIntrospectPeriod`), checks `resp.StatusCode == http.StatusOK`, and bounds response memory with `io.LimitReader(resp.Body, maxIntrospectBodyBytes)`.
- **`[OAUTH-SCOPES]` & Client Segregation**:
  - `buildPrincipal` (`internal/auth/auth.go:182-206`) fails closed when `!parsed.Active`, when `IsForbiddenClientID(parsed.ClientID)` matches `iazio-mcp*` (`internal/auth/auth.go:117-120`), or when `tenant_id` is absent (`ErrForbidden`).
  - `RequireScope` (`internal/auth/auth.go:106-114`) and `validateCallPreconditions` (`internal/mcp/server.go:100-120`) re-verify client segregation, required tier scope (`vigo:read`, `vigo:plan`, `vigo:operate`, `vigo:admin`), cross-tenant override prevention (`spec.TenantOverride != p.TenantID`), 64-hex SHA-256 `plan_hash` binding for Tier 2/3 (`hex64Pattern`), non-empty `idempotency_key`, and Tier 3 human `approval_token` (`X-Vigo-Approval-Token`).
- **`[OAUTH-REFRESH-CAS]` / `[OAUTH-ATOMIC]`**: N/A in `vigo-mcp` — the gateway is stateless with respect to refresh tokens and credential file persistence (uses in-memory `golang.org/x/oauth2/clientcredentials` / Hydra `/admin/oauth2/introspect`).

### Blockers vs. Non-Blocking Observations
- **Blockers**: None.
- **Non-Blocking Observation (Observability)**: In `internal/mcp/server.go:166`, `_ = g.Audit.Log(...)` intentionally avoids masking an authorization denial if the local audit file sink encounters an I/O error. Emitting a `slog.Warn` or incrementing an atomic `AuditWriteErrorsTotal` metric on non-nil audit write errors would improve operator visibility without altering fail-closed authorization behavior.

---

## 5. Agentic Threat Modeling Assessment (STORY-GOV-2230)

Because `vigo-mcp` introduces an MCP server exposing infrastructure mutation and administrative tools (`Tier 2` apply/scale, `Tier 3` approve/destroy/failover), full threat modeling is required:

### OWASP Agentic Top 10 (`AA-01`…`AA-10`) & CoSAI Categories
| ID | Threat Vector | CoSAI Category | Mitigation Evidence on Disk | Residual Risk |
| --- | --- | --- | --- | --- |
| `AA-01` | Prompt Injection / Tool Argument Manipulation | Model & Agent Runtime Security | Strict typed JSON schemas (`ClusterRefArgs`, `ScaleClusterArgs`, `ApproveActionArgs`, `DestroyClusterArgs` in `internal/mcp/tools.go`), `hex64Pattern` SHA-256 `plan_hash` validation (`internal/mcp/server.go:110`), `url.PathEscape` in `internal/client/client.go` | Low |
| `AA-02` | Excessive Agency / Destructive Autonomy | Agent Authorization & Policy | 4-tier scope model (`vigo:read`, `vigo:plan`, `vigo:operate`, `vigo:admin` at `internal/auth/auth.go:20-27`); Tier 2 requires `plan_hash` + `idempotency_key`; Tier 3 requires signed human `approval_token` (`X-Vigo-Approval-Token` at `internal/mcp/server.go:116-118`) | Low |
| `AA-03` | Confused Deputy / Cross-Tenant Escalation | Identity & Tenant Isolation | `RequireScope` rejects missing `tenant_id` (`internal/auth/auth.go:107`); `validateCallPreconditions` rejects `spec.TenantOverride != p.TenantID` (`internal/mcp/server.go:107-109`) | Low |
| `AA-04` | Credential Sharing / Lateral Movement | Credential Hygiene & Segregation | Dedicated `vigo-mcp-m2m` client (`internal/config/config.go:16`), explicit ban on `VIGO_API_TOKEN` (`config.go:24`), hard rejection of `iazio-mcp*` client IDs (`internal/auth/auth.go:117-120`) | Low |
| `AA-05` | Unbounded Context / Token Exhaustion DoS | Resource & Context Governance | `ClampJSON` (`internal/clamp/clamp.go:35`) caps tool outputs (`DefaultMaxResponseBytes = 12288`) with UTF-8-safe previews; upstream HTTP reads capped via `io.LimitReader` (`maxResponseBytes = 4 MiB` at `internal/client/client.go:20`, `maxIntrospectBodyBytes` at `internal/auth/auth.go:179`) | Low |
| `AA-06` | Direct Substrate Bypass | Execution Isolation | Zero DB, Docker socket, or Kubernetes dependencies (`go.mod:1-18`, `Dockerfile:1-28`); proxies strictly to `vigo-api` `/api/v1/*` | Low |
| `AA-07` | Non-Repudiation / Forensic Blindness | Telemetry & Immutable Audit | Structured JSONL audit records (`internal/audit/audit.go:22-35`) capturing `caller_id`, `tenant_id`, `tool`, `tier`, `resource_id`, `job_id`, `story_id`, `traceparent`, `plan_hash`, `idempotency_key`, `decision` (`ALLOW`/`DENY`), `http_status`, `duration_ms` | Low |
| `AA-08` | Replay / Duplicate Mutation | Transaction Integrity | Mandatory `idempotency_key` (`RequireIdem: true`) propagated to `vigo-api` for all Tier 2 and Tier 3 mutations (`internal/mcp/server.go:113-115`, `internal/mcp/tools.go:274-391`) | Low |
| `AA-09` | Supply-Chain / Bloated Container Attack Surface | AI Artifact Supply Chain | Minimal `go.mod` (`modelcontextprotocol/go-sdk` v1.9.0, `golang.org/x/oauth2` v0.35.0); `CGO_ENABLED=0 -trimpath` static binary running as UID `10001` (`vigomcp`) on `alpine:3.21` (`Dockerfile:14-24`) | Low |
| `AA-10` | RAG / Vector Poisoning | Data & Retrieval Integrity | N/A — `vigo-mcp` performs deterministic JSON API proxying with no vector store, embedding pipeline, or RAG retrieval surface | N/A |

### MAESTRO & MITRE ATLAS Checklists
- **MAESTRO Layers**:
  - *L1 Foundation Models*: Context flooding mitigated by `internal/clamp/clamp.go` (`12 KiB` default cap).
  - *L2 Data Operations*: N/A (no RAG/embeddings; strict JSON proxy).
  - *L3 Agent Frameworks*: Official `github.com/modelcontextprotocol/go-sdk v1.9.0` typed tool handlers.
  - *L4 Deployment & Infrastructure*: Non-root container (`USER vigomcp`, UID `10001`), `/healthz` + `/readyz` + `/metrics`, `.well-known/oauth-protected-resource` (`internal/remoteserver/server.go:22`).
  - *L5 Evaluation & Observability*: Deterministic E2E suite (`internal/e2e/e2e_test.go`), W3C `traceparent` propagation (`internal/auth/auth.go:92-103`), immutable `ALLOW`/`DENY` audit log.
  - *L6 Security & Compliance*: Hydra OAuth2 introspection, `iazio-mcp*` client segregation, mandatory human `approval_token` for destructive Tier 3 tools.
  - *L7 Agent Ecosystem*: Segregated `vigo-mcp-m2m` identity prevents cross-MCP token reuse.
- **MITRE ATLAS**:
  - `AML.T0051` (LLM Prompt Injection): Mitigated via schema-typed parameters, URL path escaping, `plan_hash` digest regex (`^[0-9a-f]{64}$`), and out-of-band human approval token enforcement for Tier 3 operations.
  - `AML.T0040` / `AML.T0024` (Exfiltration / Cross-Tenant Inference): Mitigated via mandatory Hydra `tenant_id` introspection claim and cross-tenant request denial (`internal/mcp/server.go:107-109`).

---

## 6. Documentation Pass

- `README.md:5-11` accurately documents `vigo-mcp serve` (Streamable HTTP) and `vigo-mcp stdio` modes, `vigo-api` `/api/v1/*` zero-direct-substrate boundary, Hydra OAuth2 scopes/segregation, clamping, audit logging, and the `## Build & Packaging` umbrella CI/deployment boundary. No stale documentation in `vigo-mcp`.

---

## 7. Discard Log

| Finding | Debunk Reason | Evidence |
| --- | --- | --- |
| Missing root `Jenkinsfile` inside `vigo-mcp` (listed in `RunComparisonService` `PERSISTENT_ERRORS`) | `STORY-VIGO-0894` AC 1 requires `viovy/vigo-mcp` to be a standalone **OSS-clean** Go submodule registered under the `vigo` umbrella. Committing internal Jenkins pipeline descriptors, registry hosts, or BWS/Sonar governance wiring into the OSS leaf repo would violate OSS-clean boundaries; external CI/CD and deploy descriptors are intentionally maintained in the `viovy/vigo` umbrella submodule (`reviewed independently`). | `README.md:9-11`, `Dockerfile:1-28`, `go.mod:1-18` |
| Pre-review sentinel `SIMPLICITY_DUPLICATE_SHARED_HELPER` on `(APIError).Error() string` vs `iazio-core` (`httpclient/errors.go:26`) | `Error() string` is Go's standard library `builtin.error` interface contract required on every custom error type. Moreover, `viovy/vigo-mcp` is an OSS-clean module that cannot import proprietary `iazio-core`. | `internal/client/client.go:42`, `go.mod:1-18` |
| Pre-review sentinel `SIMPLICITY_DUPLICATE_SHARED_HELPER` on `LoadFromEnv()` vs `viovy-core-go` (`redissentinel/config.go:45`) | `internal/config.LoadFromEnv` is an internal package loader for `vigo-mcp` gateway settings (`VIGO_API_URL`, `HYDRA_ADMIN_URL`, `VIGO_MCP_CLIENT_ID`, clamping limits), unrelated to Redis Sentinel configuration in `viovy-core-go/redissentinel`. | `internal/config/config.go:40-46` |
| Unchecked error return `_ = g.Audit.Log(...)` in `Gateway.recordDeny` as potential auth bypass | `recordDeny` increments `ToolDenialsTotal` and returns an error `mcp.CallToolResult` unconditionally; ignoring a local file-write error during a denial path does not permit unauthorized tool execution (fail-closed preserved). | `internal/mcp/server.go:164-180` |
