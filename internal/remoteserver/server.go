package remoteserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/viovy/vigo-mcp/internal/auth"
	mcpserver "github.com/viovy/vigo-mcp/internal/mcp"
)

const (
	contentTypeJSON       = "application/json"
	contentTypePromText   = "text/plain; version=0.0.4; charset=utf-8"
	headerContentType     = "Content-Type"
	headerWWWAuthenticate = "WWW-Authenticate"
	pathWellKnownOAuth    = "/.well-known/oauth-protected-resource"
)

// Config configures the Streamable HTTP gateway server.
type Config struct {
	BasePath              string
	ResourceURL           string
	AuthorizationURL      string
	AuthEnabled           bool
	Introspector          auth.Introspector
	Gateway               *mcpserver.Gateway
	MCPFactory            func(r *http.Request) *mcp.Server
}

// NewHandler builds the HTTP mux serving Streamable HTTP MCP, probes, metrics, and RFC 9728 metadata.
func NewHandler(cfg Config) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", handleHealthz)
	mux.HandleFunc("/readyz", handleReadyz)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		handleMetrics(w, cfg.Gateway)
	})
	mux.HandleFunc(pathWellKnownOAuth, func(w http.ResponseWriter, r *http.Request) {
		handleProtectedResource(w, r, cfg)
	})

	factory := cfg.MCPFactory
	if factory == nil && cfg.Gateway != nil {
		srv := cfg.Gateway.NewServer()
		factory = func(_ *http.Request) *mcp.Server { return srv }
	}
	streamable := mcp.NewStreamableHTTPHandler(factory, nil)
	authed := withAuthMiddleware(streamable, cfg)

	mux.Handle("/mcp", authed)
	mux.Handle("/", authed)
	if base := normalizedBasePath(cfg.BasePath); base != "" {
		mux.HandleFunc(base+pathWellKnownOAuth, func(w http.ResponseWriter, r *http.Request) {
			handleProtectedResource(w, r, cfg)
		})
		mux.Handle(base+"/mcp", http.StripPrefix(base, authed))
		mux.Handle(base+"/", http.StripPrefix(base, authed))
	}
	return mux
}

func normalizedBasePath(raw string) string {
	trimmed := strings.Trim(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return ""
	}
	return "/" + trimmed
}

func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set(headerContentType, contentTypeJSON)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func handleReadyz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set(headerContentType, contentTypeJSON)
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

func handleMetrics(w http.ResponseWriter, gw *mcpserver.Gateway) {
	var calls, denials, clamped, auditErrors int64
	if gw != nil && gw.Metrics != nil {
		calls = gw.Metrics.ToolCallsTotal.Load()
		denials = gw.Metrics.ToolDenialsTotal.Load()
		clamped = gw.Metrics.ClampedTotal.Load()
		auditErrors = gw.Metrics.AuditErrorsTotal.Load()
	}
	w.Header().Set(headerContentType, contentTypePromText)
	_, _ = fmt.Fprintf(w,
		"# HELP vigo_mcp_tool_calls_total Total MCP tool invocations.\n"+
			"# TYPE vigo_mcp_tool_calls_total counter\n"+
			"vigo_mcp_tool_calls_total %d\n"+
			"# HELP vigo_mcp_tool_denials_total Total denied MCP tool invocations.\n"+
			"# TYPE vigo_mcp_tool_denials_total counter\n"+
			"vigo_mcp_tool_denials_total %d\n"+
			"# HELP vigo_mcp_responses_clamped_total Total clamped oversized MCP responses.\n"+
			"# TYPE vigo_mcp_responses_clamped_total counter\n"+
			"vigo_mcp_responses_clamped_total %d\n"+
			"# HELP vigo_mcp_audit_errors_total Total failed audit log writes.\n"+
			"# TYPE vigo_mcp_audit_errors_total counter\n"+
			"vigo_mcp_audit_errors_total %d\n",
		calls, denials, clamped, auditErrors,
	)
}

func handleProtectedResource(w http.ResponseWriter, r *http.Request, cfg Config) {
	resource := strings.TrimRight(cfg.ResourceURL, "/")
	if resource == "" {
		scheme := "http"
		if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		prefix := strings.TrimRight(r.Header.Get("X-Forwarded-Prefix"), "/")
		if prefix == "" {
			prefix = normalizedBasePath(cfg.BasePath)
		}
		resource = scheme + "://" + r.Host + prefix
	}
	authServers := []string{}
	if cfg.AuthorizationURL != "" {
		authServers = append(authServers, cfg.AuthorizationURL)
	}
	w.Header().Set(headerContentType, contentTypeJSON)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"resource":              resource,
		"authorization_servers": authServers,
		"scopes_supported":      []string{auth.ScopeRead, auth.ScopePlan, auth.ScopeOperate, auth.ScopeAdmin},
	})
}

func withAuthMiddleware(next http.Handler, cfg Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if tp := r.Header.Get(auth.TraceparentHeaderName); tp != "" {
			ctx = auth.WithTraceparent(ctx, tp)
		}
		if !cfg.AuthEnabled {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		bearer, ok := auth.ParseBearerHeader(r.Header.Get("Authorization"))
		if !ok {
			writeAuthError(w, http.StatusUnauthorized, cfg, "missing or malformed Authorization Bearer header")
			return
		}
		if cfg.Introspector == nil {
			writeAuthError(w, http.StatusUnauthorized, cfg, "introspector not configured")
			return
		}
		principal, err := cfg.Introspector.Introspect(ctx, bearer)
		if err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, auth.ErrForbidden) {
				status = http.StatusForbidden
			}
			writeAuthError(w, status, cfg, err.Error())
			return
		}
		ctx = auth.WithPrincipal(ctx, principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func writeAuthError(w http.ResponseWriter, status int, cfg Config, msg string) {
	if status == http.StatusUnauthorized {
		metaURL := strings.TrimRight(cfg.ResourceURL, "/") + pathWellKnownOAuth
		w.Header().Set(headerWWWAuthenticate, fmt.Sprintf(`Bearer resource_metadata="%s"`, metaURL))
	}
	w.Header().Set(headerContentType, contentTypeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
