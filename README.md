# vigo-mcp

Model Context Protocol (MCP) gateway for the ViGo infrastructure lifecycle platform.

- Speaks **Streamable HTTP** (`vigo-mcp serve`) and **stdio** (`vigo-mcp stdio`).
- Proxies strictly to `vigo-api` OpenAPI `/api/v1/*` JSON endpoints — zero direct PostgreSQL, Docker socket, or Kubernetes access.
- Enforces Ory Hydra OAuth2 Bearer introspection, tenant isolation (`X-Tenant-ID`), auth segregation (dedicated `vigo-mcp-m2m` client), tiered scopes (`vigo:read`, `vigo:plan`, `vigo:operate`, `vigo:admin`), response token-budget clamping, and immutable JSONL audit logging.

## Build & Packaging

Container images build directly from the root `Dockerfile` (`vigo-mcp serve`). External CI/CD pipelines, deployment manifests, and OAuth/Sonar descriptors are maintained in the `viovy/vigo` umbrella repository to keep this leaf repository free of CI and governance metadata.
