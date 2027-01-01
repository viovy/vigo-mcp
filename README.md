# vigo-mcp

Model Context Protocol (MCP) gateway for the ViGo infrastructure lifecycle platform.

- Speaks **Streamable HTTP** (`vigo-mcp serve`) and **stdio** (`vigo-mcp stdio`).
- Proxies strictly to `vigo-api` OpenAPI `/api/v1/*` JSON endpoints — zero direct PostgreSQL, Docker socket, or Kubernetes access.
- Enforces Ory Hydra OAuth2 Bearer introspection, tenant isolation (`X-Tenant-ID`), auth segregation (dedicated `vigo-mcp-m2m` client), tiered scopes (`vigo:read`, `vigo:plan`, `vigo:operate`, `vigo:admin`), response token-budget clamping, and immutable JSONL audit logging.
- Bridges monitoring findings into the iazio dark factory via the Tier 2 `vigo_finding_report` tool (`vigo:operate`). The tool emits a signed CloudEvents v1.0 `io.viovy.vigo.finding.reported` envelope (`X-Vigo-Signature-256` HMAC-SHA256) to `iazio-harness-api` `/api/v1/webhooks/vigo-events`, which feeds the normal error-remediation intake and deep-review/story pipeline instead of requiring manual `intake_error_remediation` calls.

## Finding Report Tool

`vigo_finding_report` accepts `summary` (required), a required `idempotency_key` (or `fingerprint` fallback; missing both is denied before delivery), optional `cluster_id`, `finding_type` (`monitoring.finding`, `alert.firing`, `alert.resolved`, `drift.detected`), `severity`, `error_code`, `failure_category`, `error_text`, `service`, `repo`, `submodule`, `host_id`, `issue_action_class`, and structured `evidence`, plus optional `story_id`/`job_id` audit correlation. The validated idempotency key is propagated into the CloudEvent `idempotencykey` field and `Idempotency-Key` HTTP header; findings are deduplicated server-side by fingerprint and routed into the same failure/story lifecycle as `vigo-api` signed alert/drift CloudEvents.

## Build & Packaging

Container images build directly from the root `Dockerfile` (`vigo-mcp serve`). External CI/CD pipelines, deployment manifests, and OAuth/Sonar descriptors are maintained in the `viovy/vigo` umbrella repository to keep this leaf repository free of CI and governance metadata.

## Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VIGO_API_URL` | *(required)* | Base URL of `vigo-api` (`/api/v1/*`). |
| `VIGO_MCP_HTTP_ADDR` | `:8080` | Streamable HTTP listen address. |
| `VIGO_MCP_BASE_PATH` | `/vigo-mcp` | Reverse-proxy mount prefix. |
| `HYDRA_ADMIN_URL` | *(required in serve)* | Ory Hydra admin introspection URL. |
| `OAUTH_TOKEN_URL` | *(required in stdio)* | Ory Hydra token endpoint for `client_credentials`. |
| `OAUTH_CLIENT_ID` | `vigo-mcp-m2m` | Dedicated M2M client ID (`iazio-mcp*` rejected). |
| `OAUTH_CLIENT_SECRET` | *(required)* | Secret resolved at runtime from BWS. |
| `VIGO_MCP_MAX_RESPONSE_BYTES` | `12288` | Maximum MCP tool response byte budget (min `512`). |
| `VIGO_MCP_AUDIT_LOG_PATH` | *(stderr)* | Append-only JSONL audit log file path. |
| `VIGO_MCP_FINDINGS_WEBHOOK_URL` | *(unset)* | Signed findings webhook sink (for example `http://iazio-harness-api-1:8080/api/v1/webhooks/vigo-events`). When unset, `vigo_finding_report` fails closed with a configuration error. |
| `VIGO_CLOUDEVENTS_HMAC_SECRET` | *(unset)* | Shared HMAC-SHA256 secret used by `vigo-api`, `vigo-mcp`, and `iazio-harness-api` to sign/verify Vigo CloudEvents (`X-Vigo-Signature-256`). |
