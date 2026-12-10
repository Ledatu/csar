package router

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ledatu/csar/internal/proxy"
)

// Wire adapter for the hosted MCP receiver's private, versioned summary. This
// does not parse RPC bodies or trust caller-provided identity/diagnostics.
type mcpAuditMetadata struct {
	Version           int    `json:"version"`
	Method            string `json:"method"`
	Tool              string `json:"tool,omitempty"`
	ProtocolVersion   string `json:"protocol_version"`
	InitializeVersion string `json:"initialize_version,omitempty"`
	Outcome           string `json:"outcome"`
	Reason            string `json:"reason,omitempty"`
	RPCCode           *int   `json:"rpc_code,omitempty"`
	UpstreamStatus    int    `json:"upstream_status,omitempty"`
}

func isMCPAuditRoute(rt *route) bool {
	return rt.method == http.MethodPost && rt.originalPath == "/seller-mcp/rpc"
}

func trustedMCPAuditRoute(rt *route) bool {
	if !isMCPAuditRoute(rt) {
		return false
	}
	b := rt.config.Backend
	if b.TLS == nil || b.TLS.InsecureSkipVerify || b.TLS.CAFile == "" || b.TLS.CertFile == "" || b.TLS.KeyFile == "" {
		return false
	}
	targets := slices.Clone(b.Targets)
	if b.TargetURL != "" {
		targets = append(targets, b.TargetURL)
	}
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if !strings.HasPrefix(target, "https://") {
			return false
		}
	}
	return true
}

func readMCPAuditMetadata(headers http.Header, status int) *mcpAuditMetadata {
	values := headers.Values(proxy.MCPAuditHeader)
	if len(values) != 1 || len(values[0]) > 1024 {
		return nil
	}
	var m mcpAuditMetadata
	decoder := json.NewDecoder(strings.NewReader(values[0]))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&m) != nil || decoder.Decode(new(any)) != io.EOF || m.Version != 1 {
		return nil
	}
	if !slices.Contains([]string{"unavailable", "other", "initialize", "ping", "tools/list", "tools/call", "resources/list", "resources/templates/list", "resources/read", "resources/subscribe", "resources/unsubscribe", "prompts/list", "prompts/get", "completion/complete", "logging/setLevel", "notifications/initialized", "notifications/cancelled", "notifications/progress", "notifications/roots/list_changed"}, m.Method) {
		return nil
	}
	if !slices.Contains([]string{"", "other", "list_campaigns", "get_report_capabilities", "query_analytics"}, m.Tool) || (m.Tool != "" && m.Method != "tools/call") {
		return nil
	}
	if !safeMCPVersion(m.ProtocolVersion) || (m.InitializeVersion != "" && (!safeMCPVersion(m.InitializeVersion) || m.Method != "initialize")) {
		return nil
	}
	if !slices.Contains([]string{"", "response_unclassified", "invalid_accept", "invalid_content_type", "unsupported_protocol_version", "invalid_rpc_payload", "empty_rpc_payload", "request_body_unavailable", "unsupported_rpc_batch", "invalid_last_event_id", "protocol_rejected", "rpc_error", "rpc_parse_error", "rpc_invalid_request", "rpc_method_not_found", "rpc_invalid_params", "rpc_internal_error", "rpc_header_mismatch", "tool_failed", "invalid_tool_input", "campaign_unavailable", "campaign_authorization_unavailable", "upstream_request_invalid", "upstream_request_failed", "upstream_http_error", "upstream_content_type", "upstream_response_unavailable", "upstream_invalid_json", "verified_grant_required", "origin_denied", "unexpected_query"}, m.Reason) {
		return nil
	}
	if m.RPCCode != nil && ((*m.RPCCode != 0 && (*m.RPCCode < -32768 || *m.RPCCode > -32000)) || m.Outcome != "rpc_error") {
		return nil
	}
	if m.UpstreamStatus != 0 && (m.UpstreamStatus < 100 || m.UpstreamStatus > 599 || m.Outcome != "tool_error" || m.Reason != "upstream_http_error") {
		return nil
	}
	switch m.Outcome {
	case "success":
		if status != 200 || m.Reason != "" {
			return nil
		}
	case "accepted":
		if status != 202 || m.Reason != "" {
			return nil
		}
	case "http_error":
		if status < 400 || m.Reason == "" {
			return nil
		}
	case "tool_error":
		if status != 200 || m.Reason == "" {
			return nil
		}
	case "rpc_error":
		if (status != 200 && status != 400) || m.Reason == "" {
			return nil
		}
	case "unavailable":
		if m.Reason != "response_unclassified" {
			return nil
		}
	default:
		return nil
	}
	return &m
}

func safeMCPVersion(v string) bool {
	if v == "absent" || v == "other" {
		return true
	}
	if len(v) != 10 {
		return false
	}
	_, err := time.Parse("2006-01-02", v)
	return err == nil
}
