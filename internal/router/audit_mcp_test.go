package router

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/proxy"
)

func TestMCPAuditPrivateUpstreamContract(t *testing.T) {
	const secret = "private-canary"
	const valid = `{"version":1,"method":"tools/call","tool":"query_analytics","protocol_version":"2025-06-18","outcome":"tool_error","reason":"upstream_http_error","upstream_status":503}`
	for _, tc := range []struct {
		name, wire, path                                        string
		status                                                  int
		unverified, insecure, transportFailure, duplicates, off bool
		want                                                    bool
	}{
		{name: "tool-error-over-200", wire: valid, path: "/seller-mcp/rpc", status: 200, want: true},
		{name: "protocol-400", wire: `{"version":1,"method":"initialize","protocol_version":"2099-01-01","outcome":"http_error","reason":"unsupported_protocol_version"}`, path: "/seller-mcp/rpc", status: 400, want: true},
		{name: "sdk-error-code-zero", wire: `{"version":1,"method":"tools/call","tool":"other","protocol_version":"absent","outcome":"rpc_error","reason":"rpc_invalid_params","rpc_code":0}`, path: "/seller-mcp/rpc", status: 200, want: true},
		{name: "success", wire: `{"version":1,"method":"tools/list","protocol_version":"absent","outcome":"success"}`, path: "/seller-mcp/rpc", status: 200, want: true},
		{name: "old-receiver", path: "/seller-mcp/rpc", status: 400},
		{name: "foreign-route", wire: valid, path: "/foreign", status: 200},
		{name: "unverified", wire: valid, path: "/seller-mcp/rpc", status: 200, unverified: true},
		{name: "untrusted-tls", wire: valid, path: "/seller-mcp/rpc", status: 200, insecure: true},
		{name: "transport-failure", wire: valid, path: "/seller-mcp/rpc", status: 200, transportFailure: true},
		{name: "duplicates", wire: valid, path: "/seller-mcp/rpc", status: 200, duplicates: true},
		{name: "disabled", wire: valid, path: "/seller-mcp/rpc", status: 200, off: true},
		{name: "unexpected-fields", wire: strings.TrimSuffix(valid, "}") + `,"arguments":"` + secret + `"}`, path: "/seller-mcp/rpc", status: 200},
		{name: "reflected-method", wire: strings.Replace(valid, "tools/call", secret, 1), path: "/seller-mcp/rpc", status: 200},
		{name: "reflected-tool", wire: strings.Replace(valid, "query_analytics", secret, 1), path: "/seller-mcp/rpc", status: 200},
		{name: "reflected-reason", wire: strings.Replace(valid, "upstream_http_error", secret, 1), path: "/seller-mcp/rpc", status: 200},
		{name: "reflected-version", wire: strings.Replace(valid, "2025-06-18", secret, 1), path: "/seller-mcp/rpc", status: 200},
		{name: "false-success", wire: `{"version":1,"method":"tools/list","protocol_version":"absent","outcome":"success"}`, path: "/seller-mcp/rpc", status: 400},
		{name: "oversized", wire: strings.Repeat("x", 1025), path: "/seller-mcp/rpc", status: 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(proxy.MCPAuditHeader) != "" {
					t.Error("caller spoof forwarded")
				}
				if tc.wire != "" {
					w.Header().Set(proxy.MCPAuditHeader, tc.wire)
				}
				if tc.duplicates {
					w.Header().Add(proxy.MCPAuditHeader, tc.wire)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"error":{"message":"`+secret+`"}}`)
			}))
			defer upstream.Close()
			p, err := proxy.New(upstream.URL, proxy.WithTransport(upstream.Client().Transport))
			if err != nil {
				t.Fatal(err)
			}
			capture := true
			rt := &route{method: "POST", originalPath: tc.path, routeKey: "POST:" + tc.path, auditMode: config.AuditModeAll, auditCapture: &config.AuditCaptureConfig{Request: &capture, IncludeQuery: &capture}, config: config.RouteConfig{Backend: config.BackendConfig{TargetURL: upstream.URL, TLS: &config.BackendTLSConfig{CAFile: "fixture", CertFile: "fixture", KeyFile: "fixture", InsecureSkipVerify: tc.insecure}}}}
			if tc.off {
				rt.auditMode = config.AuditModeOff
				rt.auditCapture = nil
			}
			recorder := &stubAuditRecorder{}
			router := &Router{auditClient: recorder}
			handler := router.wrapUpstreamWithAudit(rt, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				state := auditState(r)
				if state != nil {
					state.upstream = true
					if tc.unverified {
						state.verified = false
					}
				}
				p.ServeHTTP(w, r)
				if tc.transportFailure && state != nil {
					state.transportFailure = true
				}
			}))
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(`{"arguments":"`+secret+`"}`))
			req.URL.RawQuery = "private_query=" + secret
			req.Header.Set(gatewayctx.HeaderSubject, "fixture-owner")
			req.Header.Set(gatewayctx.HeaderCredentialID, "fixture-grant")
			req.Header.Set(proxy.MCPAuditHeader, valid)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Result().Header.Get(proxy.MCPAuditHeader) != "" {
				t.Fatal("private header leaked to client")
			}
			if w.Code != tc.status || !strings.Contains(w.Body.String(), secret) {
				t.Fatal("client response changed")
			}
			if tc.off {
				if len(recorder.events) != 0 {
					t.Fatal("audit off emitted")
				}
				return
			}
			if len(recorder.events) != 1 {
				t.Fatal("missing or duplicate audit")
			}
			var metadata map[string]json.RawMessage
			if json.Unmarshal(recorder.events[0].Metadata, &metadata) != nil {
				t.Fatal("invalid audit")
			}
			_, got := metadata["mcp"]
			if got != tc.want {
				t.Fatalf("summary=%t want=%t audit=%s", got, tc.want, recorder.events[0].Metadata)
			}
			if isMCPAuditRoute(rt) && strings.Contains(string(recorder.events[0].Metadata), secret) {
				t.Fatal("MCP error body entered audit")
			}
			if isMCPAuditRoute(rt) && (len(recorder.events[0].BeforeState) > 0 || len(recorder.events[0].AfterState) > 0) {
				t.Fatal("RPC bodies entered audit")
			}
		})
	}
}

func TestMCPAuditPreservesRouterAuthenticationReason(t *testing.T) {
	recorder := &stubAuditRecorder{}
	router := &Router{auditClient: recorder}
	rt := &route{method: "POST", originalPath: "/seller-mcp/rpc", routeKey: "POST:/seller-mcp/rpc", auditMode: config.AuditModeAll}
	handler := router.wrapUpstreamWithAudit(rt, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := auditState(r)
		state.verified = false
		state.identity = gatewayctx.Identity{}
		state.stage = "authentication"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"error":{"code":"auth_failed","message":"authentication required"}}`)
	}))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("POST", "/seller-mcp/rpc", nil))
	if len(recorder.events) != 1 || !strings.Contains(string(recorder.events[0].Metadata), "auth_failed") || strings.Contains(string(recorder.events[0].Metadata), `"mcp"`) {
		t.Fatal("router denial diagnostic lost", recorder.events)
	}
}
