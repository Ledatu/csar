package router

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ledatu/csar-core/audit/summary"
	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/proxy"
)

func TestUniversalOperationAudit(t *testing.T) {
	const secret = "private-canary"
	const success = `{"version":1,"protocol":"http","operation":"orders.list","method":"GET","outcome":"success"}`
	const failure = `{"version":1,"protocol":"future_rpc","operation":"new_tool.v7","method":"execute/read","outcome":"error","error":{"layer":"dependency","type":"new_failure_type","upstream_status":503}}`
	for _, tc := range []struct {
		name, wire, path                                                                           string
		status                                                                                     int
		unverified, insecure, transportFailure, duplicates, anonymous, off, notEnabled, errorsOnly bool
		want                                                                                       bool
		events                                                                                     int
	}{
		{name: "ordinary-api-no-credential", wire: success, path: "/orders", status: 200, want: true, events: 1},
		{name: "new-protocol-and-operation", wire: failure, path: "/custom-rpc", status: 200, want: true, events: 1},
		{name: "semantic-error-http200", wire: failure, path: "/custom-rpc", status: 200, errorsOnly: true, want: true, events: 1},
		{name: "semantic-success-errors-only", wire: success, path: "/orders", status: 200, errorsOnly: true},
		{name: "http503", wire: failure, path: "/orders", status: 503, want: true, events: 1},
		{name: "missing-summary", path: "/orders", status: 503, events: 1},
		{name: "unknown-field", wire: strings.TrimSuffix(failure, "}") + `,"report_proof":"` + secret + `"}`, path: "/orders", status: 200, events: 1},
		{name: "false-success", wire: success, path: "/orders", status: 503, events: 1},
		{name: "active-secret", wire: strings.Replace(success, "orders.list", secret, 1), path: "/orders", status: 200, events: 1},
		{name: "duplicate", wire: success, path: "/orders", status: 200, duplicates: true, events: 1},
		{name: "unverified", wire: success, path: "/orders", status: 200, unverified: true, events: 1},
		{name: "anonymous", wire: success, path: "/orders", status: 200, anonymous: true, events: 1},
		{name: "untrusted-tls", wire: success, path: "/orders", status: 200, insecure: true, events: 1},
		{name: "transport-failure", wire: success, path: "/orders", status: 200, transportFailure: true, events: 1},
		{name: "not-enabled", wire: success, path: "/orders", status: 200, notEnabled: true, events: 1},
		{name: "audit-off", wire: success, path: "/orders", status: 200, off: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(summary.Header) != "" {
					t.Error("caller spoof forwarded")
				}
				if tc.wire != "" {
					w.Header().Set(summary.Header, tc.wire)
				}
				if tc.duplicates {
					w.Header().Add(summary.Header, tc.wire)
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
			capture := true // Defense in depth even if a runtime route bypassed validation.
			rt := &route{method: "POST", originalPath: tc.path, routeKey: "POST:" + tc.path, auditMode: config.AuditModeAll, auditCapture: &config.AuditCaptureConfig{Response: "summary", Request: &capture, IncludeQuery: &capture}, config: config.RouteConfig{Backend: config.BackendConfig{TargetURL: upstream.URL, TLS: &config.BackendTLSConfig{CAFile: "fixture", CertFile: "fixture", KeyFile: "fixture", InsecureSkipVerify: tc.insecure}}}}
			if tc.notEnabled {
				rt.auditCapture = nil
			}
			if tc.off {
				rt.auditMode = config.AuditModeOff
				rt.auditCapture = nil
			}
			if tc.errorsOnly {
				rt.auditMode = config.AuditModeErrors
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
				if state != nil && tc.transportFailure {
					state.transportFailure = true
				}
			}))
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(`{"arguments":"`+secret+`"}`))
			req.URL.RawQuery = "report_proof=" + secret
			req.Header.Set("Authorization", "Bearer "+secret)
			req.Header.Set(summary.Header, success)
			if !tc.anonymous {
				req.Header.Set(gatewayctx.HeaderSubject, "fixture-owner")
			}
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if out.Header().Get(summary.Header) != "" || out.Code != tc.status || !strings.Contains(out.Body.String(), secret) {
				t.Fatal("client response changed/private header exposed")
			}
			if len(recorder.events) != tc.events {
				t.Fatalf("events=%d want=%d", len(recorder.events), tc.events)
			}
			if tc.events == 0 {
				return
			}
			event := recorder.events[0]
			var metadata map[string]json.RawMessage
			if json.Unmarshal(event.Metadata, &metadata) != nil {
				t.Fatal("invalid event")
			}
			_, got := metadata["operation"]
			if got != tc.want {
				t.Fatalf("summary=%t want=%t metadata=%s", got, tc.want, event.Metadata)
			}
			if summaryAuditRoute(rt) && (strings.Contains(string(event.Metadata), secret) || len(event.BeforeState) > 0 || len(event.AfterState) > 0) {
				t.Fatal("payload entered audit")
			}
		})
	}
}

func TestSummaryAuditPreservesRouterDenialClassification(t *testing.T) {
	recorder := &stubAuditRecorder{}
	router := &Router{auditClient: recorder}
	rt := &route{method: "POST", originalPath: "/custom-rpc", routeKey: "POST:/custom-rpc", auditMode: config.AuditModeAll, auditCapture: &config.AuditCaptureConfig{Response: "summary"}}
	handler := router.wrapUpstreamWithAudit(rt, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := auditState(r)
		state.verified = false
		state.identity = gatewayctx.Identity{}
		state.stage = "authentication"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"error":{"code":"auth_failed","message":"private-canary"}}`)
	}))
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, httptest.NewRequest("POST", "/custom-rpc", nil))
	if len(recorder.events) != 1 {
		t.Fatal("router denial missing")
	}
	raw := string(recorder.events[0].Metadata)
	if !strings.Contains(raw, "auth_failed") || strings.Contains(raw, "private-canary") || strings.Contains(raw, `"operation"`) {
		t.Fatal("denial classification lost or private data captured", raw)
	}
}
