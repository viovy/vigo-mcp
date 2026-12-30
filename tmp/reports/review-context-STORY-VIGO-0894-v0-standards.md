# Pre-Bundled standards Context: STORY-VIGO-0894 (v0)

## BLIND CRITIC AXIS: Standards & Architecture Critic
- You are the isolated Standards & Architecture Critic. Evaluate ONLY family instructions, conformance rules, and deep-module seam invariants in this pack.
- Do NOT evaluate or restate Story acceptance criteria from the Spec axis; stay blind to them.
- Emit explicit `standards_verdict: PASS` or `standards_verdict: FAIL` in review frontmatter. A passing spec match must never mask a standards/architecture defect.


## NON-DELEGATION GUARDRAIL (MACHINE-ENFORCED)
- You are a leaf critic pass. Do NOT invoke review skills, review-scheme, subagents, nested critic loops, or spawn any child agent/reviewer process.
- Evidence must come only from this bounded context pack plus the surgical read valve.
- Environment is locked with AUTOPILOT_REVIEW_NON_DELEGATION=1 and AUTOPILOT_REVIEW_SUBAGENT=1; recursive delegation is forbidden.


## Reuse-Before-Write Check (MACHINE-ENFORCED)
- Before accepting new production code, search shared leaf packages `iazio-core/pkg`, `autopilot/pkg`, and repository internal helpers plus stdlib; reuse existing primitives instead of bespoke retry, chunking, locking, or parsing boilerplate.
- Flag duplicate exported helper signatures already present in shared modules and production net LOC above **40 per Acceptance Criterion** without ADR justification; generated code, golden fixtures, and test files are exempt.

## STANDARDS AXIS INPUT (Family Instructions / Conformance Rules / Deep-Module Seam Invariants + Git Diff Only)

### Family Instructions & Conformance Rule Corpus
- Canonical review prefix assets at byte 0 define binding family instructions, anti-sycophancy, clear-code review framework, and critic/review rules.
- ai/agents/adversarial-reviewer.md
- ai/agents/deep-bug-hunter.md
- ai/agents/silent-failure-hunter.md
- ai/commands/skeptical-review.md
- ai/rules/core/09-critic-and-reviews.md
- ai/rules/clear-code-review-framework.md
- ai/rules/anti_sycophancy.md
- ai/rules/review_probe_completeness.md

### Conformance Rules (ai/contracts/conformance-rules.v1.json excerpt)
{
  "version": "1.0.0",
  "last_updated": "2026-10-27T10:00:00Z",
  "rules": {
    "CONF-BYPASS-B99": {
      "id": "CONF-BYPASS-B99",
      "kind": "regex",
      "version": "1.0.0",
      "deprecated": false,
      "pattern": "git\\s+push\\s+(-\\S+\\s+)*(origin|upstream)\\s+[^\\n]*\\b(main|master)\\b|git\\s+push\\s+(-\\S+\\s+)*(HEAD:)?(main|master)\\b|git\\s+commit[^\\n]*-m[^\\n]*(checkpoint|pointer)[^\\n]*",
      "severity": "error",
      "applies_to": [
        "scripts/**",
        "**/scripts/**",
        "Makefile*",
        "**/Makefile*",
        "Jenkinsfile*",
        "**/Jenkinsfile*",
        "ai/**/*.sh"
      ],
      "exemptions": [
        "**/*_test.go",
        "ai/contracts/**",
        "pkg/canonical/embedded/ai/contracts/**"
      ],
      "description": "Direct base-branch delivery / adversarial theater (Rule B99): bans automation that pushes or commits straight to main/master of the project remote (origin/upstream, or an explicit main/master refspec), bypassing PR gates, review-scheme proof and branch protection, and bans fabricated evidence — self-authored review artifacts on no-op branches, hand-written downstream-release reports, or posted commit statuses that were not produced by the real gate. Publishing to a wiki remote (git push wiki HEAD:master) is documentation delivery with no PR path and is intentionally out of scope.",
      "remediation": "Deliver through a feature branch + PR (autopilot git-flow ship/ase-ship). Never fabricate review-scheme, Sonar, Jenkins or downstream-release proof; if a gate is red, fix the root cause or halt with a typed SIR (RULE-CI-13)."
    },
    "CONF-BYPASS-B97-BG": {
      "id": "CONF-BYPASS-B97-BG",
      "kind": "regex",
      "version": "1.0.0",
      "deprecated": false,
      "pattern": "RULE-B97-BG",
      "invert_match": true,
      "severity": "error",
      "applies_to": [
        "ai/skills/autopilot/SKILL.md",
        "ai/bootstrap/autonomous-contract.md"
      ],
      "description": "Turn Completion Invariant regression guard (Rule B97-BG): agents must never yield on background waits during an active ASE. The canonical skill and contract must keep the RULE-B97-BG directive.",
      "remediation": "Restore the 'Turn Completion Invariant - No Yield on Background Waits (RULE-B97-BG)' directive in both ai/skills/autopilot/SKILL.md and ai/bootstrap/autonomous-contract.md.",
      "related_rule": "ai/rules/anti_bypass_conformance.md"
    },
    "CONF-BAN-B97-BG-YIELD": {
      "id": "CONF-BAN-B97-BG-YIELD",
      "kind": "regex",
      "version": "1.0.0",
      "deprecated": false,
      "pattern": "(?i)(I'll continue automatically|will be resumed automatically|continue automatically when it finishes|I'll report back|on completion I'll|Waiting\\s+~?[0-9]+.*via\\s+schedule|waiting\\s+until\\s+.*rate[- ]limit\\s+reset)",
      "invert_match": false,
      "severity": "error",
      "applies_to": [
        "ai/skills/**/*.md",
        "ai/bootstrap/**/*.md",
        "ai/commands/**/*.md"
      ],
      "description": "Hard ban (Rule B97-BG): agent-facing instructions must never grant permission to yield on a background wait, defer with a promise to continue later, or claim prose-only schedule/rate-limit waits during an active ASE. No exemption, allowlist, single-tool fallback, or --allow flag is permitted.",
      "remediation": "Remove the yield/deferral/ghost-schedule permission. Instruct agents to continue on the background result or run blocking autopilot-git-flow wait-rate-limit / autopilot pr monitor in the same turn and only yield on named human-only gates.",
      "related_rule": "ai/rules/anti_bypass_conformance.md"
    },
    "CONF-BYPASS-B97-GHOST-SCHEDULE": {
      "id": "CONF-BYPASS-B97-GHOST-SCHEDULE",
      "kind": "regex",
      "version": "1.0.0",
      "deprecated": false,
      "pattern": "wait-rate-limit",
      "invert_match": true,
      "severity": "error",
      "applies_to": [
        "ai/skills/autopilot/SKILL.md",
        "ai/bootstrap/autonomous-contract.md"
      ],
      "description": "Ghost-schedule and GitHub rate-limit recovery regression guard (Rule B97-BG / RULE-CI-06): ai/skills/autopilot/SKILL.md and ai/bootstrap/autonomous-contract.md must direct agents to native blocking autopilot-git-flow wait-rate-limit instead of prose-only schedule waits.",
      "remediation": "Restore the autopilot-git-flow wait-rate-limit directive and SIR_GHOST_SCHEDULE_YIELD guard in ai/skills/autopilot/SKILL.md and ai/bootstrap/autonomous-contract.md.",
      "related_rule": "ai/rules/anti_bypass_conformance.md"
    },
    "CONF-BYPASS-B106": {
      "id": "CONF-BYPASS-B106",
... [conformance rules capped]

### Deep-Module Seam Invariants
- Preserve public seams and module boundaries; no leaky abstractions, hidden cross-module coupling, or shallow pass-through wrappers.
- Changes must keep dependency direction acyclic and isolate side effects behind existing seams.
- Touched seam symbols: APIError, ApplyClusterArgs, ApproveActionArgs, CallMeta, ClampJSON, Client, Close, ClusterRefArgs, CommonArgs, Config, DestroyCluster, DestroyClusterArgs, DriftArgs, ErrForbidden, ErrUnauthorized, Error, FailoverFederation, FailoverFederationArgs, Gateway, GetCostCap, GetDrift, GetHealth, GetTopology, HasScope, HydraIntrospector, Introspect, Introspector, IsForbiddenClientID, ListAlerts, LoadFromEnv, Log, Logger, Metrics, MetricsQueryArgs, New, NewHandler, NewLogger, NewM2MTokenSource, NewServer, OpenFileLogger, ParseBearerHeader, PlanCluster, PlanClusterArgs, Principal, PrincipalFromContext, QueryMetrics, Record, RequireScope, Response, Result, RunClusterAction, ScaleClusterArgs, TraceparentFromContext, Validate, WithPrincipal, WithTraceparent, applyHeaders, buildEnvelope, buildGateway, buildPrincipal, callSpec, clampedEnvelope, ctxKey, do, envPreviewLen, executeTool, extractExtString, extractTenantID, firstNonEmpty, handleAlertsList, handleApplyCluster, handleApproveAction, handleCostCapGet, handleDestroyCluster, handleDriftList, handleFailoverFederation, handleHealthGet, handleHealthz, handleMetrics, handleMetricsQuery, handlePlanCluster, handleProtectedResource, handleReadyz, handleScaleCluster, handleTopologyGet, hydraIntrospectResponse, isLoopbackHost, main, normalizedBasePath, parseScopes, postIntrospect, recordAllow, recordDeny, registerMutateTools, registerReadTools, registerTools, resolvePrincipal, run, runHTTP, runStdio, safeUTF8Prefix, validateCallPreconditions, validateClientID, validateURL, withAuthMiddleware, writeAuthError



## Domain Sentinel Checklist: OAuth/Hydra/BWS Auth & Metadata Secrets (`oauth-secrets`)
Matched paths: internal/auth/auth.go, internal/auth/auth_test.go
- [OAUTH-REFRESH-CAS] Rotate/revoke refresh tokens with atomic compare-and-swap in a transaction; replay outside grace revokes family, never resurrects tokens. (Postmortem: refresh-token CAS race)
- [OAUTH-SECRETS] Persist only BWS secret refs in metadata/config; resolve in-process at runtime; never write literal client_secret/access/refresh tokens or shell exports. (Postmortem: literal secret committed)
- [OAUTH-ARGV] Never pass credentials via curl argv flags or logs; redact tokens and fail closed on invalid_grant/revoked family. (Postmortem: curl argv credential leak)
- [OAUTH-SCOPES] Constant-time secret compare, least-privilege scopes/audience, expiry checks, clean-room OSS metadata without credentials. (Postmortem: over-scoped token)
- [OAUTH-ATOMIC] Write token/credential files atomically (temp+fsync+chmod 0600+rename) under a lock to prevent concurrent refresh truncation. (Postmortem: truncated agent.json)

## Deterministic Pre-Review Sentinel Findings (Must Fix)
- [SIMPLICITY_DUPLICATE_SHARED_HELPER] `simplicity-reuse` (internal/client/client.go:42): duplicate exported helper signature (APIError).Error() string already present in iazio-core (httpclient/errors.go:26) — Reuse the existing shared/stdlib helper instead of duplicating exported signature Error (check iazio-core/pkg, autopilot/pkg, and internal helpers).
- [SIMPLICITY_DUPLICATE_SHARED_HELPER] `simplicity-reuse` (internal/config/config.go:45): duplicate exported helper signature LoadFromEnv() Config already present in viovy-core-go (redissentinel/config.go:45) — Reuse the existing shared/stdlib helper instead of duplicating exported signature LoadFromEnv (check iazio-core/pkg, autopilot/pkg, and internal helpers).

## 3. Changed Diff Hunks & Complete Enclosing Function/Method Bodies
- **Modified Files in Scope (21)**: `internal/audit/audit.go`, `internal/auth/auth.go`, `internal/clamp/clamp.go`, `internal/client/client.go`, `internal/config/config.go`, `internal/mcp/server.go`, `internal/mcp/tools.go`, `internal/remoteserver/server.go`, `Dockerfile`, `cmd/vigo-mcp/main.go`, `README.md`, `go.mod`, `cmd/vigo-mcp/main_test.go`, `internal/audit/audit_test.go`, `internal/auth/auth_test.go`, `internal/clamp/clamp_test.go`, `internal/client/client_test.go`, `internal/config/config_test.go`, `internal/e2e/e2e_test.go`, `internal/mcp/tools_test.go`, `internal/remoteserver/server_test.go`

### File: `internal/audit/audit.go`
```diff
diff --git a/internal/audit/audit.go b/internal/audit/audit.go
new file mode 100644
index 0000000..cac4f49
--- /dev/null
+++ b/internal/audit/audit.go
@@ -0,0 +1,107 @@
+package audit
+
+import (
+	"encoding/json"
+	"fmt"
+	"io"
+	"os"
+	"path/filepath"
+	"sync"
+	"time"
+)
+
+const (
+	// DecisionAllow marks an authorized and executed MCP tool call.
+	DecisionAllow = "ALLOW"
+	// DecisionDeny marks a rejected MCP tool call.
+	DecisionDeny = "DENY"
+)
+
+// Record is an immutable structured audit entry emitted for every MCP tool call.
+type Record struct {
+	Timestamp      string `json:"timestamp"`
+	CallerID       string `json:"caller_id"`
+	TenantID       string `json:"tenant_id"`
+	Tool           string `json:"tool"`
+	Tier           int    `json:"tier"`
+	ResourceID     string `json:"resource_id,omitempty"`
+	JobID          string `json:"job_id,omitempty"`
+	StoryID        string `json:"story_id,omitempty"`
+	Traceparent    string `json:"traceparent,omitempty"`
+	PlanHash       string `json:"plan_hash,omitempty"`
+	IdempotencyKey string `json:"idempotency_key,omitempty"`
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `internal/auth/auth.go`
```diff
diff --git a/internal/auth/auth.go b/internal/auth/auth.go
new file mode 100644
index 0000000..865c399
--- /dev/null
+++ b/internal/auth/auth.go
@@ -0,0 +1,265 @@
+package auth
+
+import (
+	"context"
+	"encoding/json"
+	"errors"
+	"fmt"
+	"io"
+	"net/http"
+	"net/url"
+	"strings"
+	"time"
+
+	"golang.org/x/oauth2"
+	"golang.org/x/oauth2/clientcredentials"
+)
+
+const (
+	// ScopeRead authorizes Tier 0 read-only infrastructure/observability tools.
+	ScopeRead = "vigo:read"
+	// ScopePlan authorizes Tier 1 dry-run planning tools.
+	ScopePlan = "vigo:plan"
+	// ScopeOperate authorizes Tier 2 plan-hash-bound apply/scale mutations.
+	ScopeOperate = "vigo:operate"
+	// ScopeAdmin authorizes Tier 3 approval-gated destroy/failover/approval actions.
+	ScopeAdmin = "vigo:admin"
+
+	// ApprovalHeaderName is the HTTP header carrying Tier 3 signed human approval.
+	ApprovalHeaderName = "X-Vigo-Approval-Token"
+	// PlanHashHeaderName is the HTTP header carrying the 64-hex SHA-256 plan hash.
+	PlanHashHeaderName = "X-Vigo-Plan-Hash"
+	// TenantHeaderName is the HTTP header propagating the authenticated tenant ID.
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `internal/clamp/clamp.go`
```diff
diff --git a/internal/clamp/clamp.go b/internal/clamp/clamp.go
new file mode 100644
index 0000000..2217f15
--- /dev/null
+++ b/internal/clamp/clamp.go
@@ -0,0 +1,97 @@
+package clamp
+
+import (
+	"encoding/json"
+	"unicode/utf8"
+)
+
+const (
+	defaultHint = "Narrow query filters (cluster_id, limit, or PromQL selector) to fit within the MCP token budget."
+	minFloor    = 512
+)
+
+// Result captures the outcome of clamping a JSON tool payload to a byte budget.
+type Result struct {
+	Body          []byte
+	OriginalBytes int
+	ReturnedBytes int
+	OmittedBytes  int
+	Truncated     bool
+}
+
+type clampedEnvelope struct {
+	Truncated     bool   `json:"truncated"`
+	OriginalBytes int    `json:"original_bytes"`
+	ReturnedBytes int    `json:"returned_bytes"`
+	OmittedBytes  int    `json:"omitted_bytes"`
+	Hint          string `json:"hint"`
+	Preview       string `json:"preview"`
+}
+
+// ClampJSON enforces a strict maximum byte budget on JSON responses.
+// Oversized payloads are replaced with a valid UTF-8 JSON envelope carrying
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `internal/client/client.go`
```diff
diff --git a/internal/client/client.go b/internal/client/client.go
new file mode 100644
index 0000000..b95a0f2
--- /dev/null
+++ b/internal/client/client.go
@@ -0,0 +1,271 @@
+package client
+
+import (
+	"bytes"
+	"context"
+	"encoding/json"
+	"fmt"
+	"io"
+	"net/http"
+	"net/url"
+	"strings"
+	"time"
+
+	"github.com/viovy/vigo-mcp/internal/auth"
+)
+
+const (
+	defaultTimeout    = 15 * time.Second
+	maxResponseBytes  = 4 << 20
+	contentTypeJSON   = "application/json"
+	headerContentType = "Content-Type"
+	headerAuth        = "Authorization"
+	pathClusters      = "/api/v1/clusters"
+	pathSolutions     = "/api/v1/solutions"
+	pathInfras        = "/api/v1/infrastructures"
+	pathApps          = "/api/v1/applications"
+	pathObsAlerts     = "/api/v1/observability/alerts"
+	pathObsMetrics    = "/api/v1/observability/metrics"
+	pathObsTargets    = "/api/v1/observability/targets"
+	pathObsHealth     = "/api/v1/observability/health"
+	pathLifecyclePlan = "/api/v1/lifecycle/plan"
+	pathLifecycleRun  = "/api/v1/lifecycle/run"
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `internal/config/config.go`
```diff
diff --git a/internal/config/config.go b/internal/config/config.go
new file mode 100644
index 0000000..5a66f70
--- /dev/null
+++ b/internal/config/config.go
@@ -0,0 +1,136 @@
+package config
+
+import (
+	"fmt"
+	"net/url"
+	"os"
+	"strconv"
+	"strings"
+)
+
+const (
+	// DefaultHTTPAddr is the default listen address for Streamable HTTP mode.
+	DefaultHTTPAddr = ":8080"
+	// DefaultBasePath is the default reverse-proxy mount prefix.
+	DefaultBasePath = "/vigo-mcp"
+	// DefaultOAuthClientID is the dedicated Hydra M2M client ID for vigo-mcp.
+	DefaultOAuthClientID = "vigo-mcp-m2m"
+	// DefaultMaxResponseBytes clamps tool payloads to stay within the MCP token budget (~3k tokens).
+	DefaultMaxResponseBytes = 12288
+	// MinResponseBytes is the minimum safe byte floor for clamped JSON envelopes.
+	MinResponseBytes = 512
+
+	// ProhibitedStaticAuthEnv is explicitly prohibited as fallback auth for vigo-mcp.
+	ProhibitedStaticAuthEnv = "VIGO_API_TOKEN"
+)
+
+// Config holds runtime configuration for the vigo-mcp gateway.
+type Config struct {
+	VigoAPIURL              string
+	HTTPAddr                string
+	BasePath                string
+	HydraAdminURL           string
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `internal/mcp/server.go`
```diff
diff --git a/internal/mcp/server.go b/internal/mcp/server.go
new file mode 100644
index 0000000..f2d9ab0
--- /dev/null
+++ b/internal/mcp/server.go
@@ -0,0 +1,227 @@
+package mcpserver
+
+import (
+	"context"
+	"encoding/json"
+	"errors"
+	"fmt"
+	"net/http"
+	"regexp"
+	"strings"
+	"sync/atomic"
+	"time"
+
+	"github.com/modelcontextprotocol/go-sdk/mcp"
+	"github.com/viovy/vigo-mcp/internal/audit"
+	"github.com/viovy/vigo-mcp/internal/auth"
+	"github.com/viovy/vigo-mcp/internal/clamp"
+	"github.com/viovy/vigo-mcp/internal/client"
+)
+
+const (
+	tierRead    = 0
+	tierPlan    = 1
+	tierOperate = 2
+	tierAdmin   = 3
+
+	errMissingPrincipal = "unauthorized: authenticated principal required"
+	errCrossTenant      = "forbidden: requested tenant_id does not match authenticated caller"
+	errInvalidPlanHash  = "plan_hash must be a 64-character lowercase hexadecimal SHA-256 digest"
+	errMissingIdemKey   = "idempotency_key is required for mutating operations"
+	errMissingApproval  = "approval_token is required for Tier 3 operations"
+	errMissingClusterID = "cluster_id is required"
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `internal/mcp/tools.go`
```diff
diff --git a/internal/mcp/tools.go b/internal/mcp/tools.go
new file mode 100644
index 0000000..fa6af40
--- /dev/null
+++ b/internal/mcp/tools.go
@@ -0,0 +1,392 @@
+package mcpserver
+
+import (
+	"context"
+	"errors"
+	"net/http"
+	"strings"
+
+	"github.com/modelcontextprotocol/go-sdk/mcp"
+	"github.com/viovy/vigo-mcp/internal/auth"
+	"github.com/viovy/vigo-mcp/internal/client"
+)
+
+const (
+	fieldClusterID      = "cluster_id"
+	fieldAction         = "action"
+	fieldLayer          = "layer"
+	fieldPlanHash       = "plan_hash"
+	fieldIdempotencyKey = "idempotency_key"
+)
+
+// CommonArgs holds optional tenant and audit correlation metadata shared by tools.
+type CommonArgs struct {
+	TenantID string `json:"tenant_id,omitempty" jsonschema:"Optional tenant ID; must match authenticated caller tenant."`
+	StoryID  string `json:"story_id,omitempty" jsonschema:"Optional governing story ID for audit trail correlation."`
+	JobID    string `json:"job_id,omitempty" jsonschema:"Optional execution job ID for audit trail correlation."`
+}
+
+// ClusterRefArgs identifies a target cluster for read or cost queries.
+type ClusterRefArgs struct {
+	CommonArgs
+	ClusterID string `json:"cluster_id" jsonschema:"Target ViGo cluster identifier."`
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `internal/remoteserver/server.go`
```diff
diff --git a/internal/remoteserver/server.go b/internal/remoteserver/server.go
new file mode 100644
index 0000000..3c14e62
--- /dev/null
+++ b/internal/remoteserver/server.go
@@ -0,0 +1,172 @@
+package remoteserver
+
+import (
+	"encoding/json"
+	"errors"
+	"fmt"
+	"net/http"
+	"strings"
+
+	"github.com/modelcontextprotocol/go-sdk/mcp"
+	"github.com/viovy/vigo-mcp/internal/auth"
+	mcpserver "github.com/viovy/vigo-mcp/internal/mcp"
+)
+
+const (
+	contentTypeJSON       = "application/json"
+	contentTypePromText   = "text/plain; version=0.0.4; charset=utf-8"
+	headerContentType     = "Content-Type"
+	headerWWWAuthenticate = "WWW-Authenticate"
+	pathWellKnownOAuth    = "/.well-known/oauth-protected-resource"
+)
+
+// Config configures the Streamable HTTP gateway server.
+type Config struct {
+	BasePath              string
+	ResourceURL           string
+	AuthorizationURL      string
+	AuthEnabled           bool
+	Introspector          auth.Introspector
+	Gateway               *mcpserver.Gateway
+	MCPFactory            func(r *http.Request) *mcp.Server
+}
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `Dockerfile`
```diff
diff --git a/Dockerfile b/Dockerfile
new file mode 100644
index 0000000..abdc0a5
--- /dev/null
+++ b/Dockerfile
@@ -0,0 +1,28 @@
+# OSS leaf image for vigo-mcp (zero direct DB, Docker, or kubectl dependencies).
+FROM golang:1.26-alpine AS build
+ARG TARGETOS=linux
+ARG TARGETARCH=amd64
+ENV GOTOOLCHAIN=auto
+WORKDIR /src
+COPY go.mod go.sum ./
+RUN go mod download
+COPY cmd cmd
+COPY internal internal
+ARG GIT_VERSION=0.1.0-dev
+ARG GIT_COMMIT=unknown
+RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
+  -ldflags="-s -w -X main.version=${GIT_VERSION} -X main.commit=${GIT_COMMIT}" \
+  -o /out/vigo-mcp ./cmd/vigo-mcp
+
+FROM alpine:3.21
+RUN apk add --no-cache ca-certificates wget \
+  && adduser -D -H -u 10001 vigomcp \
+  && mkdir -p /var/lib/vigo-mcp/audit \
+  && chown -R 10001:10001 /var/lib/vigo-mcp
+COPY --from=build /out/vigo-mcp /usr/local/bin/vigo-mcp
+USER vigomcp
+EXPOSE 8080
+HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
+  CMD wget -q --spider http://127.0.0.1:8080/healthz || exit 1
+ENTRYPOINT ["/usr/local/bin/vigo-mcp"]
+CMD ["serve"]
```

### File: `cmd/vigo-mcp/main.go`
```diff
diff --git a/cmd/vigo-mcp/main.go b/cmd/vigo-mcp/main.go
new file mode 100644
index 0000000..3eae3a1
--- /dev/null
+++ b/cmd/vigo-mcp/main.go
@@ -0,0 +1,157 @@
+package main
+
+import (
+	"context"
+	"errors"
+	"fmt"
+	"log/slog"
+	"net/http"
+	"os"
+	"os/signal"
+	"strings"
+	"syscall"
+	"time"
+
+	"github.com/modelcontextprotocol/go-sdk/mcp"
+	"github.com/viovy/vigo-mcp/internal/audit"
+	"github.com/viovy/vigo-mcp/internal/auth"
+	"github.com/viovy/vigo-mcp/internal/client"
+	"github.com/viovy/vigo-mcp/internal/config"
+	mcpserver "github.com/viovy/vigo-mcp/internal/mcp"
+	"github.com/viovy/vigo-mcp/internal/remoteserver"
+)
+
+var (
+	version = "0.1.0-dev"
+	commit  = "unknown"
+)
+
+func main() {
+	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
+	if err := run(os.Args[1:]); err != nil {
+		slog.Error("vigo-mcp exited with error", slog.String("error", err.Error()))
# ... [hunk lines capped for single-read pack; use surgical read_file if needed]
```

### File: `README.md`
```diff
diff --git a/README.md b/README.md
index 671acc3..ec91257 100644
--- a/README.md
+++ b/README.md
@@ -5,3 +5,7 @@ Model Context Protocol (MCP) gateway for the ViGo infrastructure lifecycle platf
 - Speaks **Streamable HTTP** (`vigo-mcp serve`) and **stdio** (`vigo-mcp stdio`).
 - Proxies strictly to `vigo-api` OpenAPI `/api/v1/*` JSON endpoints — zero direct PostgreSQL, Docker socket, or Kubernetes access.
 - Enforces Ory Hydra OAuth2 Bearer introspection, tenant isolation (`X-Tenant-ID`), auth segregation (dedicated `vigo-mcp-m2m` client), tiered scopes (`vigo:read`, `vigo:plan`, `vigo:operate`, `vigo:admin`), response token-budget clamping, and immutable JSONL audit logging.
+
+## Build & Packaging
+
+Container images build directly from the root `Dockerfile` (`vigo-mcp serve`). External CI/CD pipelines, deployment manifests, and OAuth/Sonar descriptors are maintained in the `viovy/vigo` umbrella repository to keep this leaf repository free of CI and governance metadata.
```

### File: `go.mod`
```diff
diff --git a/go.mod b/go.mod
new file mode 100644
index 0000000..45b316f
... [diff hunks capped to single-read <=750-line ceiling; use <=3 surgical reads if needed]

## 4. 1-Hop AST/Symbol Caller, Callee & Interface Definitions
```go
// internal/audit/audit.go
type Record struct {
	Timestamp      string `json:"timestamp"`
	CallerID       string `json:"caller_id"`
	TenantID       string `json:"tenant_id"`
	Tool           string `json:"tool"`
	Tier           int    `json:"tier"`
	ResourceID     string `json:"resource_id,omitempty"`
	JobID          string `json:"job_id,omitempty"`
	StoryID        string `json:"story_id,omitempty"`
	Traceparent    string `json:"traceparent,omitempty"`
	PlanHash       string `json:"plan_hash,omitempty"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	Decision       string `json:"decision"`
	HTTPStatus     int    `json:"http_status,omitempty"`
	DurationMS     int64  `json:"duration_ms"`
	OriginalBytes  int    `json:"original_bytes,omitempty"`
	ReturnedBytes  int    `json:"returned_bytes,omitempty"`
	ClampedBytes   int    `json:"clamped_bytes,omitempty"`
	Truncated      bool   `json:"truncated,omitempty"`
	Error          string `json:"error,omitempty"`
}

// internal/audit/audit.go
type Logger struct {
	mu     sync.Mutex
	writer io.Writer
	closer io.Closer
	nowFn  func() time.Time
}

// internal/auth/auth.go
type ctxKey int

// internal/auth/auth.go
type Principal struct {
	Subject   string
	ClientID  string
	TenantID  string
	Scopes    map[string]bool
	RawBearer string
	StoryID   string
	JobID     string
}

// internal/auth/auth.go
type Introspector interface {
	Introspect(ctx context.Context, bearer string) (Principal, error)
}

// internal/auth/auth.go
type HydraIntrospector struct {
	AdminURL string
	HTTP     *http.Client
}

// internal/auth/auth.go
type hydraIntrospectResponse struct {
	Active   bool           `json:"active"`
	Sub      string         `json:"sub"`
	ClientID string         `json:"client_id"`
	Scope    string         `json:"scope"`
	TenantID string         `json:"tenant_id"`
	Ext      map[string]any `json:"ext"`
}

// internal/clamp/clamp.go
type Result struct {
	Body          []byte
	OriginalBytes int
	ReturnedBytes int
	OmittedBytes  int
	Truncated     bool
}

// internal/clamp/clamp.go
type clampedEnvelope struct {
	Truncated     bool   `json:"truncated"`
	OriginalBytes int    `json:"original_bytes"`
	ReturnedBytes int    `json:"returned_bytes"`
	OmittedBytes  int    `json:"omitted_bytes"`
	Hint          string `json:"hint"`
	Preview       string `json:"preview"`
}

// internal/client/client.go
type APIError struct {
	StatusCode int
	Body       string
}

// internal/client/client.go
type CallMeta struct {
	Principal      auth.Principal
	Traceparent    string
	PlanHash       string
	IdempotencyKey string
	ApprovalHeader string
}

// internal/client/client.go
type Response struct {
	StatusCode int
	Body       []byte
}

// internal/client/client.go
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// internal/config/config.go
type Config struct {
	VigoAPIURL             string
	HTTPAddr               string
	BasePath               string
	HydraAdminURL          string
	OAuthTokenURL          string
	OAuthClientID          string
	OAuthClientSecret      string
	OAuthResourceURL       string
	OAuthAuthorizationURL  string
// ... [1-hop stubs capped for single-read ceiling]

## Surgical Read Escape Hatch (Machine-Enforced Valve)
- Primary review evidence is pre-packed above (diff hunks + complete enclosing function bodies + 1-hop AST caller/callee/interface stubs + test diffs).
- You may execute at most **5** surgical line-sliced file-read or symbol-lookup tool calls (`<= 1500` tokens / `<= 120` lines each) ONLY when 2-hop cross-file verification is genuinely required.
- **STRICTLY FORBIDDEN**: repo-wide `grep`/`rg`/`find` sweeps, directory tree crawls, shell loops, or running `go test` / `make validate-local`.
