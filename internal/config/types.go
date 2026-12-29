package config

import (
	"fmt"
	"strings"

	"github.com/ledatu/csar-core/configutil"
	"github.com/ledatu/csar/internal/logging"
	"gopkg.in/yaml.v3"
)

// SecurityConfigs is a slice of SecurityConfig that supports both a single
// YAML object and a YAML list for backward compatibility.
//
// Single object (old syntax):
//
//	x-csar-security:
//	  kms_key_id: "key-1"
//	  token_ref: "tok"
//	  inject_header: "Authorization"
//
// Array (new syntax, supports multiple credentials):
//
//	x-csar-security:
//	  - kms_key_id: "key-1"
//	    token_ref: "tok"
//	    inject_header: "Authorization"
//	  - kms_key_id: "key-2"
//	    token_ref: "client_secret"
//	    inject_header: "X-Client-Secret"
type SecurityConfigs []SecurityConfig

// UnmarshalYAML handles a bare string (profile reference), a single SecurityConfig
// object, or an array of mixed strings and objects.
//
// Supported syntaxes:
//
//	x-csar-security: "my_profile"                  # bare string → profile ref
//	x-csar-security: { kms_key_id: ..., ... }      # inline object (old syntax)
//	x-csar-security:
//	  - "my_profile"                                # profile ref in array
//	  - { kms_key_id: ..., ... }                    # inline object in array
func (sc *SecurityConfigs) UnmarshalYAML(value *yaml.Node) error {
	// Scalar string → single profile reference.
	if value.Kind == yaml.ScalarNode {
		*sc = SecurityConfigs{{Profile: value.Value}}
		return nil
	}

	// Sequence → mixed array of strings (profile refs) and mapping objects.
	if value.Kind == yaml.SequenceNode {
		var items []SecurityConfig
		for _, item := range value.Content {
			if item.Kind == yaml.ScalarNode {
				items = append(items, SecurityConfig{Profile: item.Value})
			} else {
				var cfg SecurityConfig
				if err := item.Decode(&cfg); err != nil {
					return err
				}
				items = append(items, cfg)
			}
		}
		*sc = items
		return nil
	}

	// Mapping → single inline object, wrap in a slice.
	var single SecurityConfig
	if err := value.Decode(&single); err != nil {
		return err
	}
	*sc = SecurityConfigs{single}
	return nil
}

// Config holds the top-level CSAR configuration.
type Config struct {
	SnapshotOriginBindingMissing bool `yaml:"-" json:"-"`
	// OriginPolicyVersion is snapshot provenance, never a YAML override.
	// Zero identifies legacy coordinators that cannot preserve receiver policies.
	OriginPolicyVersion uint32            `yaml:"-" json:"-"`
	PolicyVersions      map[string]uint32 `yaml:"-" json:"-"`
	// Include is a list of file paths or glob patterns to merge into this config.
	// Paths are resolved relative to the directory of the file containing the include.
	// Processed before YAML unmarshaling of the main config body.
	Include []string `yaml:"include,omitempty" json:"include,omitempty"`

	// Profile declares the deployment profile: "dev-local", "prod-single", "prod-distributed", or "".
	// Used by csar-helper validate to enforce profile-specific constraints.
	Profile string `yaml:"profile,omitempty" json:"profile,omitempty"`

	// Listen address for the API gateway.
	ListenAddr string `yaml:"listen_addr" json:"listen_addr"`

	// TLS configuration for inbound connections (clients → CSAR).
	TLS *TLSConfig `yaml:"tls,omitempty" json:"tls,omitempty"`

	// AccessControl defines global IP allowlisting. If set, only listed IPs/CIDRs
	// can reach any route (unless overridden per-route).
	AccessControl *AccessControlConfig `yaml:"access_control,omitempty" json:"access_control,omitempty"`

	// SecurityPolicy defines environment-level security constraints.
	// In "prod" mode, insecure options are rejected at startup (fail-fast).
	SecurityPolicy *SecurityPolicyConfig `yaml:"security_policy,omitempty" json:"security_policy,omitempty"`

	// SSRF configures Server-Side Request Forgery protection for outbound requests.
	// Default: blocks private, loopback, link-local and metadata IPs.
	SSRF *SSRFConfig `yaml:"ssrf_protection,omitempty" json:"ssrf_protection,omitempty"`

	// KMS configures the global Key Management Service provider and caching.
	KMS *KMSConfig `yaml:"kms,omitempty" json:"kms,omitempty"`

	// Coordinator settings for the control plane connection.
	Coordinator CoordinatorConfig `yaml:"coordinator" json:"coordinator"`

	// Redis configures an optional Redis backend for distributed router policies.
	// When set, Redis-backed throttling and response caching use this connection
	// for globally coordinated state across all CSAR pods.
	Redis *RedisConfig `yaml:"redis,omitempty" json:"redis,omitempty"`

	// OriginIssuer is router-local startup configuration, never distributed by
	// the coordinator. Only certificate/key paths are stored in configuration.
	OriginIssuer *OriginIssuerConfig `yaml:"origin_issuer,omitempty" json:"origin_issuer,omitempty"`

	// SecurityProfiles defines named, reusable security configurations.
	// Routes reference them via x-csar-security: "profile_name".
	SecurityProfiles map[string]SecurityConfig `yaml:"security_profiles,omitempty" json:"security_profiles,omitempty"`

	// CircuitBreakers defines named circuit breaker profiles.
	CircuitBreakers map[string]CircuitBreakerProfile `yaml:"circuit_breakers,omitempty" json:"circuit_breakers,omitempty"`

	TrafficSelectors map[string]TrafficSelector `yaml:"traffic_selectors,omitempty" json:"traffic_selectors,omitempty"`
	// ThrottlingPolicies defines named, reusable throttling configurations.
	// Routes reference them via x-csar-traffic: "policy_name" or x-csar-traffic.use: "policy_name".
	// Inline fields on the route override policy defaults (shallow merge).
	ThrottlingPolicies map[string]ThrottlingPolicy `yaml:"throttling_policies,omitempty" json:"throttling_policies,omitempty"`

	// CORSPolicies defines named, reusable CORS configurations.
	// Routes reference them via x-csar-cors: "policy_name".
	CORSPolicies map[string]CORSConfig `yaml:"cors_policies,omitempty" json:"cors_policies,omitempty"`

	// CachePolicies defines named, reusable response cache configurations.
	// Routes reference them via x-csar-cache: "policy_name" or x-csar-cache.use.
	CachePolicies map[string]CacheConfig `yaml:"cache_policies,omitempty" json:"cache_policies,omitempty"`

	// CacheInvalidationPolicies defines named, reusable cache invalidation configurations.
	// Routes reference them via x-csar-cache-invalidate: "policy_name" or x-csar-cache-invalidate.use.
	CacheInvalidationPolicies map[string]CacheInvalidationConfig `yaml:"cache_invalidation_policies,omitempty" json:"cache_invalidation_policies,omitempty"`

	// RetryPolicies defines named, reusable retry configurations.
	// Routes reference them via x-csar-retry: "policy_name".
	RetryPolicies map[string]RetryConfig `yaml:"retry_policies,omitempty" json:"retry_policies,omitempty"`

	// RedactPolicies defines named, reusable redaction configurations.
	// Routes reference them via x-csar-redact: "policy_name".
	RedactPolicies map[string]RedactConfig `yaml:"redact_policies,omitempty" json:"redact_policies,omitempty"`

	// AuditCapturePolicies defines named request-body capture configs for router audit.
	// Routes reference them via x-csar-audit-capture: "policy_name".
	AuditCapturePolicies map[string]AuditCaptureConfig `yaml:"audit_capture_policies,omitempty" json:"audit_capture_policies,omitempty"`

	// AuthValidatePolicies defines named, reusable auth validation configurations.
	// Routes reference them via x-csar-authn-validate: "policy_name".
	AuthValidatePolicies map[string]AuthValidateConfig `yaml:"auth_validate_policies,omitempty" json:"auth_validate_policies,omitempty"`

	// AuthzPolicies defines named, reusable authorization configurations.
	// Routes reference them via x-csar-authz: "policy_name" or x-csar-authz.use: "policy_name".
	AuthzPolicies map[string]AuthzRouteConfig `yaml:"authz_policies,omitempty" json:"authz_policies,omitempty"`

	// BackendTLSPolicies defines named, reusable outbound TLS configurations.
	// Routes reference them via x-csar-backend.tls: "policy_name" or
	// x-csar-backend.tls: { use: "policy_name", insecure_skip_verify: true }.
	// Policy definitions are terminal — they do not support the "use" field.
	BackendTLSPolicies map[string]BackendTLSPolicy `yaml:"backend_tls_policies,omitempty" json:"backend_tls_policies,omitempty"`

	// BackendPools defines named outbound HTTP transport pools. Routes reference
	// them via x-csar-backend.pool to isolate upstream failure domains.
	BackendPools map[string]BackendPoolConfig `yaml:"backend_pools,omitempty" json:"backend_pools,omitempty"`

	// GlobalThrottle defines a global rate limit applied to ALL routes as a safety net.
	// Checked before per-route throttle. Uses a fast in-memory atomic counter.
	GlobalThrottle *GlobalThrottleConfig `yaml:"global_throttle,omitempty" json:"global_throttle,omitempty"`

	// Readiness configures the dependency-aware readiness probe endpoint.
	Readiness *ReadinessConfig `yaml:"readiness,omitempty" json:"readiness,omitempty"`

	// DebugHeaders configures traceability headers (X-Request-ID, X-CSAR-Route-ID).
	DebugHeaders *DebugHeadersConfig `yaml:"debug_headers,omitempty" json:"debug_headers,omitempty"`

	// Authz configures the connection to the csar-authz gRPC service.
	// When set, routes with x-csar-authz can evaluate access policies.
	Authz *AuthzClientConfig `yaml:"authz,omitempty" json:"authz,omitempty"`

	// Audit configures the connection to the csar-audit gRPC ingest service.
	// When set, routes may emit access audit events via x-csar-audit.
	Audit *AuditClientConfig `yaml:"audit,omitempty" json:"audit,omitempty"`

	// Paths holds the OpenAPI-style route definitions with x-csar-* extensions.
	Paths map[string]PathConfig `yaml:"paths" json:"paths"`

	// Warnings holds non-fatal validation warnings (e.g. credentials over non-TLS).
	// Populated by Validate().
	Warnings []string `yaml:"-" json:"-"`
}

// TLSConfig configures inbound TLS (clients connecting to CSAR).
type TLSConfig struct {
	// CertFile is the path to the TLS certificate (PEM).
	CertFile string `yaml:"cert_file" json:"cert_file"`

	// KeyFile is the path to the TLS private key (PEM).
	KeyFile string `yaml:"key_file" json:"key_file"`

	// ClientCAFile enables mutual TLS — path to the CA that signed client certs.
	ClientCAFile string `yaml:"client_ca_file,omitempty" json:"client_ca_file,omitempty"`

	// MinVersion is the minimum TLS version ("1.2" or "1.3"). Default: "1.2".
	MinVersion string `yaml:"min_version,omitempty" json:"min_version,omitempty"`
}

// CoordinatorConfig holds settings for the control plane.
type CoordinatorConfig struct {
	// Enabled toggles the coordinator mode.
	Enabled bool `yaml:"enabled" json:"enabled"`

	// Address is the gRPC address of the coordinator.
	Address string `yaml:"address,omitempty" json:"address,omitempty"`

	// DiscoveryMethod: "static", "dns", "consul", "kubernetes"
	DiscoveryMethod string `yaml:"discovery_method,omitempty" json:"discovery_method,omitempty"`

	// TLS settings for the router → coordinator gRPC connection.
	// CAFile is the path to the CA certificate used to verify the coordinator server.
	CAFile string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`

	// CertFile is the client certificate (PEM) for mTLS to the coordinator.
	CertFile string `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`

	// KeyFile is the client private key (PEM) for mTLS to the coordinator.
	KeyFile string `yaml:"key_file,omitempty" json:"key_file,omitempty"`

	// AllowInsecure, if true, permits plaintext gRPC to the coordinator.
	// For development only — requires explicit opt-in.
	AllowInsecure bool `yaml:"allow_insecure,omitempty" json:"allow_insecure,omitempty"`

	// InvalidationBufferSize is the number of token invalidation events
	// buffered for replay on router reconnect. Default: 1000, minimum: 100.
	InvalidationBufferSize int `yaml:"invalidation_buffer_size,omitempty" json:"invalidation_buffer_size,omitempty"`
}

// PathConfig holds per-path route definitions keyed by HTTP method.
type PathConfig map[string]RouteConfig // e.g. "get", "post", "put", "delete"

// AccessControlConfig configures IP-based access control.
// Supports individual IPs ("10.0.0.1") and CIDR ranges ("10.0.0.0/24").
type AccessControlConfig struct {
	// AllowCIDRs is the list of allowed client IP addresses or CIDR ranges.
	// If non-empty, only clients matching at least one entry are permitted.
	AllowCIDRs []string `yaml:"allow_cidrs" json:"allow_cidrs"`

	// TrustProxy controls whether X-Forwarded-For / X-Real-IP headers are
	// trusted for extracting the real client IP. Default: false (use RemoteAddr).
	TrustProxy bool `yaml:"trust_proxy,omitempty" json:"trust_proxy,omitempty"`

	// TrustedProxyCIDRs is the list of direct proxy peers allowed to supply
	// X-Forwarded-For / X-Real-IP. Headers from any other RemoteAddr are ignored.
	TrustedProxyCIDRs []string `yaml:"trusted_proxy_cidrs,omitempty" json:"trusted_proxy_cidrs,omitempty"`
}

// SourceMeta records where a config field was declared.
// Used for diagnostics and the inspect command — not serialized to YAML/proto.
type SourceMeta struct {
	File   string // absolute path to the source file
	Line   int    // line number in the source file
	Policy string // policy name if inherited, empty if inline
}

// RouteConfig defines a single route entry with x-csar-* extensions.
type RouteConfig struct {
	// Backend configuration.
	Backend BackendConfig `yaml:"x-csar-backend" json:"x-csar-backend"`

	// Security configuration (optional). Supports a single entry or a list.
	// Multiple entries inject multiple credentials into the same request.
	Security SecurityConfigs `yaml:"x-csar-security,omitempty" json:"x-csar-security,omitempty"`

	// Headers are static key-value pairs injected into every upstream request
	// for this route. Useful for fixed headers like User-Agent or x-client-secret.
	Headers map[string]string `yaml:"x-csar-headers,omitempty" json:"x-csar-headers,omitempty"`

	// AuthValidate configures inbound identity validation (JWT/JWKS).
	// Requests are rejected if the token is missing, expired, or signature-invalid.
	AuthValidate *AuthValidateConfig `yaml:"x-csar-authn-validate,omitempty" json:"x-csar-authn-validate,omitempty"`

	// OriginReceiver binds this route to a backend service principal, independently
	// of its access-token audience. Empty disables origin forwarding.
	OriginBinding  string `yaml:"x-csar-origin-binding,omitempty" json:"x-csar-origin-binding,omitempty"`
	OriginReceiver string `yaml:"x-csar-origin-receiver,omitempty" json:"x-csar-origin-receiver,omitempty"`

	// Access control — per-route IP allowlist (optional).
	// If set, overrides the global access_control for this route.
	Access *AccessControlConfig `yaml:"x-csar-access,omitempty" json:"x-csar-access,omitempty"`

	// Traffic shaping configuration (optional).
	Traffic *TrafficConfig `yaml:"x-csar-traffic,omitempty" json:"x-csar-traffic,omitempty"`

	// Resilience configuration (optional).
	Resilience *ResilienceConfig `yaml:"x-csar-resilience,omitempty" json:"x-csar-resilience,omitempty"`

	// Retry configuration (optional).
	// Automatically retries idempotent upstream requests on transient failures.
	Retry *RetryConfig `yaml:"x-csar-retry,omitempty" json:"x-csar-retry,omitempty"`

	// Redact configures response payload redaction (DLP).
	// Specified JSON fields are masked before returning to the client.
	Redact *RedactConfig `yaml:"x-csar-redact,omitempty" json:"x-csar-redact,omitempty"`

	// Tenant configures multi-tenant routing.
	// Selects a backend based on a tenant identifier from headers.
	Tenant *TenantConfig `yaml:"x-csar-tenant,omitempty" json:"x-csar-tenant,omitempty"`

	// CORS configures Cross-Origin Resource Sharing for this route.
	// Automatically handles preflight OPTIONS requests.
	CORS *CORSConfig `yaml:"x-csar-cors,omitempty" json:"x-csar-cors,omitempty"`

	// Cache configures HTTP response caching for this route.
	Cache *CacheConfig `yaml:"x-csar-cache,omitempty" json:"x-csar-cache,omitempty"`

	// ResponseCompression is opt-in and independent of URL shape or cache status.
	ResponseCompression *ResponseCompressionConfig `yaml:"x-csar-response-compression,omitempty" json:"x-csar-response-compression,omitempty"`

	// CacheInvalidate configures cache invalidation after successful mutation responses.
	CacheInvalidate *CacheInvalidationConfig `yaml:"x-csar-cache-invalidate,omitempty" json:"x-csar-cache-invalidate,omitempty"`

	// MaxResponseSize limits the maximum response body size in bytes for this route.
	// If the upstream response exceeds this, it is truncated and an error is returned.
	// Applies to DLP and Retry middleware buffering. Default: 0 (unlimited).
	MaxResponseSize int64 `yaml:"max_response_size,omitempty" json:"max_response_size,omitempty"`

	// Protocol configures per-route SDK protocol behavior.
	Protocol *ProtocolPolicy `yaml:"x-csar-protocol,omitempty" json:"x-csar-protocol,omitempty"`

	// Authz configures per-route authorization via csar-authz.
	// When present, CSAR strips spoofable headers, evaluates the access policy
	// against csar-authz, and injects trusted headers (e.g. X-User-Roles).
	Authz *AuthzRouteConfig `yaml:"x-csar-authz,omitempty" json:"x-csar-authz,omitempty"`

	// Audit controls router access audit for this route. Accepts boolean (legacy),
	// or "off", "all", "errors". When nil, POST/PUT/PATCH/DELETE default to all
	// and GET/HEAD/OPTIONS default to off.
	Audit *AuditMode `yaml:"x-csar-audit,omitempty" json:"x-csar-audit,omitempty"`

	// AuditRelease requires a broker-confirmed authorization record before cache
	// or backend dispatch. Network outcome remains a separate audit event.
	AuditRelease bool               `yaml:"x-csar-audit-release,omitempty" json:"x-csar-audit-release,omitempty"`
	UsageBudget  *UsageBudgetConfig `yaml:"x-csar-usage-budget,omitempty" json:"x-csar-usage-budget,omitempty"`

	// AuditCapture configures optional redacted request-body capture for audit events.
	AuditCapture *AuditCaptureConfig `yaml:"x-csar-audit-capture,omitempty" json:"x-csar-audit-capture,omitempty"`

	// SourceInfo records which file and line each field was declared in.
	// Populated during multi-file loading for diagnostics. Not serialized.
	SourceInfo map[string]SourceMeta `yaml:"-" json:"-"`
}

// BackendConfig configures the upstream target.
type BackendConfig struct {
	// TLSServerName selects the verified DNS identity and SNI when dialing a service alias.
	TLSServerName string `yaml:"tls_server_name,omitempty" json:"tls_server_name,omitempty"`

	// TargetURL is the upstream service URL (single target).
	TargetURL string `yaml:"target_url" json:"target_url"`

	// Targets is an array of upstream URLs for load balancing.
	// If both target_url and targets are set, target_url is prepended to targets.
	Targets []string `yaml:"targets,omitempty" json:"targets,omitempty"`

	// LoadBalancer selects the load balancing strategy.
	// Supported: "round_robin" (default), "random".
	LoadBalancer string `yaml:"load_balancer,omitempty" json:"load_balancer,omitempty"`

	// HealthCheck configures active health checking for load-balanced targets.
	// When enabled, unhealthy targets are temporarily removed from rotation.
	HealthCheck *HealthCheckConfig `yaml:"health_check,omitempty" json:"health_check,omitempty"`

	// PathRewrite replaces the matched path before proxying.
	// Supports regex capture group back-references ($1, $2, etc.)
	// when the route path contains regex variables.
	// Example: path "/api/v1/users/{id:[0-9]+}" with path_rewrite "/users/$1"
	// rewrites "/api/v1/users/42" → "/users/42".
	PathRewrite string `yaml:"path_rewrite,omitempty" json:"path_rewrite,omitempty"`

	// PathMode controls how the upstream URL path is constructed.
	// "replace" (default): target_url path replaces the incoming request path entirely.
	// "append": incoming request path is appended to target_url path.
	PathMode string `yaml:"path_mode,omitempty" json:"path_mode,omitempty"`

	// Pool selects a named backend_pools entry for outbound connection reuse and
	// connection-budget isolation. Empty uses the built-in default pool.
	Pool string `yaml:"pool,omitempty" json:"pool,omitempty"`

	// Timeout is the maximum duration CSAR will wait for this upstream request.
	// Streaming requests (WebSocket/SSE) bypass this route timeout.
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`

	// TLS configures the outbound TLS connection to this upstream.
	TLS *BackendTLSConfig `yaml:"tls,omitempty" json:"tls,omitempty"`
}

// BackendPoolConfig configures one outbound HTTP transport pool.
type BackendPoolConfig struct {
	// MaxIdleConns limits idle connections across all hosts in the pool.
	MaxIdleConns int `yaml:"max_idle_conns,omitempty" json:"max_idle_conns,omitempty"`

	// MaxIdleConnsPerHost limits idle connections retained for a single host.
	MaxIdleConnsPerHost int `yaml:"max_idle_conns_per_host,omitempty" json:"max_idle_conns_per_host,omitempty"`

	// MaxConnsPerHost limits total connections per host, including active,
	// dialing, and idle connections. Zero means unlimited.
	MaxConnsPerHost int `yaml:"max_conns_per_host,omitempty" json:"max_conns_per_host,omitempty"`

	// DialTimeout bounds TCP connection establishment.
	DialTimeout Duration `yaml:"dial_timeout,omitempty" json:"dial_timeout,omitempty"`

	// TLSHandshakeTimeout bounds TLS handshakes.
	TLSHandshakeTimeout Duration `yaml:"tls_handshake_timeout,omitempty" json:"tls_handshake_timeout,omitempty"`

	// ResponseHeaderTimeout bounds the wait for upstream response headers.
	// Zero disables the transport-level response-header timeout.
	ResponseHeaderTimeout Duration `yaml:"response_header_timeout,omitempty" json:"response_header_timeout,omitempty"`

	// IdleConnTimeout controls how long idle keep-alive connections stay open.
	IdleConnTimeout Duration `yaml:"idle_conn_timeout,omitempty" json:"idle_conn_timeout,omitempty"`

	// ExpectContinueTimeout bounds waiting for a 100-continue response.
	ExpectContinueTimeout Duration `yaml:"expect_continue_timeout,omitempty" json:"expect_continue_timeout,omitempty"`
}

// IsAppendPathMode returns true if path_mode is explicitly "append".
func (bc *BackendConfig) IsAppendPathMode() bool {
	return strings.EqualFold(bc.PathMode, "append")
}

// HealthCheckConfig configures active health checking for load-balanced targets.
type HealthCheckConfig struct {
	// Enabled turns active health checking on (default: false).
	Enabled bool `yaml:"enabled" json:"enabled"`

	// Mode is the health check protocol: "http" (default) or "tcp".
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`

	// Path is the HTTP endpoint to probe (for mode "http"), e.g. "/health".
	Path string `yaml:"path,omitempty" json:"path,omitempty"`

	// Interval is the time between health check probes (default: "10s").
	Interval Duration `yaml:"interval,omitempty" json:"interval,omitempty"`

	// Timeout is the maximum time to wait for a health check response (default: "3s").
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`

	// UnhealthyThreshold is the number of consecutive failures before
	// marking a target as unhealthy (default: 3).
	UnhealthyThreshold int `yaml:"unhealthy_threshold,omitempty" json:"unhealthy_threshold,omitempty"`

	// HealthyThreshold is the number of consecutive successes before
	// marking a target as healthy again (default: 2).
	HealthyThreshold int `yaml:"healthy_threshold,omitempty" json:"healthy_threshold,omitempty"`
}

// AllTargets returns the complete list of upstream URLs including target_url.
func (bc *BackendConfig) AllTargets() []string {
	var targets []string
	if bc.TargetURL != "" {
		targets = append(targets, bc.TargetURL)
	}
	targets = append(targets, bc.Targets...)
	return targets
}

// BackendTLSPolicy is a terminal, named outbound TLS configuration.
// Defined in the top-level backend_tls_policies map and referenced by name
// from route-level BackendTLSConfig. Policy definitions do not support the
// "use" field — they are plain value objects, keeping resolution one-pass.
type BackendTLSPolicy struct {
	// InsecureSkipVerify disables certificate verification (dev only!).
	InsecureSkipVerify bool `yaml:"insecure_skip_verify,omitempty" json:"insecure_skip_verify,omitempty"`

	// CAFile is the path to a custom CA bundle for verifying the upstream cert.
	CAFile string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`

	// CertFile is the client certificate for mTLS to the upstream.
	CertFile string `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`

	// KeyFile is the client key for mTLS to the upstream.
	KeyFile string `yaml:"key_file,omitempty" json:"key_file,omitempty"`
}

// BackendTLSConfig configures outbound TLS to an upstream.
//
// Supports three YAML syntaxes:
//
//	tls: "authn-mtls"                          # bare string → policy ref
//	tls: { ca_file: "...", cert_file: "..." }  # inline object
//	tls: { use: "authn-mtls", insecure_skip_verify: true }  # policy ref + overrides
type BackendTLSConfig struct {
	// Use is an optional reference to a named backend_tls_policies entry.
	// When set, all other fields are inherited from the policy; any
	// inline fields override the policy's values (shallow merge).
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// InsecureSkipVerify disables certificate verification (dev only!).
	InsecureSkipVerify bool `yaml:"insecure_skip_verify,omitempty" json:"insecure_skip_verify,omitempty"`

	// CAFile is the path to a custom CA bundle for verifying the upstream cert.
	CAFile string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`

	// CertFile is the client certificate for mTLS to the upstream.
	CertFile string `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`

	// KeyFile is the client key for mTLS to the upstream.
	KeyFile string `yaml:"key_file,omitempty" json:"key_file,omitempty"`

	// insecureSkipVerifySet tracks whether insecure_skip_verify was explicitly
	// present in the YAML source. Used during policy merge to distinguish
	// "not specified" (inherit from policy) from "explicitly false" (override).
	insecureSkipVerifySet bool
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax.
func (bt *BackendTLSConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		bt.Use = value.Value
		return nil
	}
	type btAlias BackendTLSConfig
	var alias btAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*bt = BackendTLSConfig(alias)

	// Detect explicit presence of insecure_skip_verify so that a route
	// can override a policy's "true" back to "false" during merge.
	if value.Kind == yaml.MappingNode {
		for i := 0; i < len(value.Content)-1; i += 2 {
			if value.Content[i].Value == "insecure_skip_verify" {
				bt.insecureSkipVerifySet = true
				break
			}
		}
	}
	return nil
}

// SecurityConfig configures token injection from the token store.
type SecurityConfig struct {
	// Profile is an optional reference to a named security_profiles entry.
	// When set, all other fields are inherited from the profile; any
	// inline fields override the profile's values (merge, not replace).
	Profile string `yaml:"profile,omitempty" json:"profile,omitempty"`

	// KMSKeyID is the optional KMS key identifier for decryption.
	// Leave empty for passthrough tokens, such as S3 SSE-managed plaintext objects.
	KMSKeyID string `yaml:"kms_key_id,omitempty" json:"kms_key_id,omitempty"`

	// TokenRef is the reference passed to AuthService to fetch the encrypted token.
	TokenRef string `yaml:"token_ref" json:"token_ref"`

	// TokenVersion is an opaque version string for cache-invalidation.
	// When the coordinator rotates a token, bumping the version causes
	// routers to re-fetch instead of serving a stale cached value.
	TokenVersion string `yaml:"token_version,omitempty" json:"token_version,omitempty"`

	// InjectHeader is the HTTP header to inject the decrypted token into (e.g. "Authorization").
	InjectHeader string `yaml:"inject_header" json:"inject_header"`

	// InjectFormat is the format template for the header value (e.g. "Bearer {token}").
	InjectFormat string `yaml:"inject_format" json:"inject_format"`

	// OnKMSError controls behavior when the KMS provider is unavailable.
	// "fail_closed" (default) — reject the request with 502.
	// "serve_stale" — use the last successfully decrypted value from cache.
	OnKMSError string `yaml:"on_kms_error,omitempty" json:"on_kms_error,omitempty"`

	// StripTokenParams controls whether query parameters used in token_ref
	// placeholders (e.g. {query.seller_id}) are removed from the request URL
	// before forwarding to the upstream. Default: true (strip).
	StripTokenParams *bool `yaml:"strip_token_params,omitempty" json:"strip_token_params,omitempty"`
}

// ShouldStripTokenParams returns whether query parameters referenced in
// token_ref should be stripped before proxying. Default: true.
func (s *SecurityConfig) ShouldStripTokenParams() bool {
	if s.StripTokenParams == nil {
		return true // default: strip
	}
	return *s.StripTokenParams
}

// SecurityPolicyConfig defines environment-level security constraints.
// In "prod" mode the bootstrap enforces strict security invariants at startup.
type SecurityPolicyConfig struct {
	// Environment is the deployment tier: "dev", "stage", or "prod".
	Environment string `yaml:"environment" json:"environment"`

	// ForbidInsecureInProd, when true (the default for prod), rejects configurations
	// that use allow_insecure or omit TLS in production.
	ForbidInsecureInProd bool `yaml:"forbid_insecure_in_prod" json:"forbid_insecure_in_prod"`

	// RequireMTLSForCoordinator, when true, requires mTLS between routers
	// and the coordinator in production.
	RequireMTLSForCoordinator bool `yaml:"require_mtls_for_coordinator" json:"require_mtls_for_coordinator"`

	// RedactSensitiveLogs controls whether token values, KMS key IDs, and other
	// security-relevant fields are redacted from structured logs.
	RedactSensitiveLogs bool `yaml:"redact_sensitive_logs" json:"redact_sensitive_logs"`
}

// KMSConfig configures the global KMS provider used for token encryption/decryption.
type KMSConfig struct {
	// Provider selects the KMS backend: "local", "yandexapi".
	Provider string `yaml:"provider" json:"provider"`

	// DefaultKeyID is the default KMS key used when a route doesn't specify one.
	DefaultKeyID string `yaml:"default_key_id,omitempty" json:"default_key_id,omitempty"`

	// OperationTimeout caps individual encrypt/decrypt calls.
	OperationTimeout Duration `yaml:"operation_timeout,omitempty" json:"operation_timeout,omitempty"`

	// Retry configures automatic retry for transient KMS errors.
	Retry *KMSRetryConfig `yaml:"retry,omitempty" json:"retry,omitempty"`

	// Cache configures the decrypt result cache.
	Cache *KMSCacheConfig `yaml:"cache,omitempty" json:"cache,omitempty"`

	// Yandex holds provider-specific settings for "yandexapi".
	Yandex *YandexKMSConfig `yaml:"yandex,omitempty" json:"yandex,omitempty"`

	// LocalKeys holds key=passphrase mappings for the "local" provider.
	LocalKeys map[string]string `yaml:"local_keys,omitempty" json:"local_keys,omitempty"`
}

// KMSRetryConfig configures retry/backoff for KMS operations.
type KMSRetryConfig struct {
	MaxAttempts int      `yaml:"max_attempts" json:"max_attempts"`
	BaseDelay   Duration `yaml:"base_delay" json:"base_delay"`
	MaxDelay    Duration `yaml:"max_delay" json:"max_delay"`
	Jitter      bool     `yaml:"jitter" json:"jitter"`
}

// KMSCacheConfig configures in-memory caching for KMS decrypt results.
type KMSCacheConfig struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	TTL        Duration `yaml:"ttl" json:"ttl"`
	MaxEntries int      `yaml:"max_entries,omitempty" json:"max_entries,omitempty"`
}

// YandexKMSConfig holds Yandex Cloud KMS specific settings.
type YandexKMSConfig struct {
	// Endpoint is the KMS API endpoint (default: https://kms.api.cloud.yandex.net/kms/v1/keys).
	Endpoint string `yaml:"endpoint,omitempty" json:"endpoint,omitempty"`

	// AuthMode selects the credential source: "iam_token", "oauth_token", "metadata".
	AuthMode string `yaml:"auth_mode,omitempty" json:"auth_mode,omitempty"`

	// IAMToken is a static IAM token (for dev/testing only).
	// Implements slog.LogValuer — always logs as "[REDACTED]".
	IAMToken logging.Secret `yaml:"iam_token,omitempty" json:"iam_token,omitempty"`

	// OAuthToken is a Yandex OAuth token exchanged for IAM tokens.
	// Implements slog.LogValuer — always logs as "[REDACTED]".
	OAuthToken logging.Secret `yaml:"oauth_token,omitempty" json:"oauth_token,omitempty"`

	// SAKeyFile is the path to a service account key file (JSON).
	SAKeyFile string `yaml:"sa_key_file,omitempty" json:"sa_key_file,omitempty"`
}

// TrafficConfig configures rate limiting / traffic shaping.
//
// Supports three YAML syntaxes:
//
//	x-csar-traffic: "standard-api"                    # bare string → policy ref
//	x-csar-traffic: { rps: 10, burst: 20, ... }       # inline object
//	x-csar-traffic: { use: "heavy-task", max_wait: "60s" }  # policy ref + overrides
type TrafficConfig struct {
	Selector  string            `yaml:"selector,omitempty" json:"selector,omitempty"`
	Profiles  map[string]string `yaml:"profiles,omitempty" json:"profiles,omitempty"`
	Selection *TrafficSelection `yaml:"selection,omitempty" json:"selection,omitempty"`
	Quotas    []RequestQuota    `yaml:"quotas,omitempty" json:"quotas,omitempty"`
	// Use is an optional reference to a named throttling_policies entry.
	// When set, all other fields are inherited from the policy; any
	// inline fields override the policy's values (shallow merge).
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// RPS is the allowed requests per second.
	RPS float64 `yaml:"rps,omitempty" json:"rps,omitempty"`

	// Requests and Period are an alternative to RPS, normalized during resolution.
	Requests *int      `yaml:"requests,omitempty" json:"requests,omitempty"`
	Period   *Duration `yaml:"period,omitempty" json:"period,omitempty"`

	// Burst is the maximum burst size for the token bucket.
	Burst int `yaml:"burst,omitempty" json:"burst,omitempty"`

	// MaxWait is the maximum time a request can wait in the queue.
	MaxWait Duration `yaml:"max_wait,omitempty" json:"max_wait,omitempty"`

	// Backend selects the rate limiting implementation.
	// "local" (default): in-memory token bucket per pod.
	// "redis": distributed GCRA via Redis (requires top-level redis config).
	// "coordinator": local token bucket with quotas dynamically assigned by the coordinator.
	Backend string `yaml:"backend,omitempty" json:"backend,omitempty"`

	// Key is a dynamic throttle key template for per-entity rate limiting.
	// Uses placeholders like {query.seller_id}, {header.X-API-Key} or
	// {path.external_id}. When set, each unique resolved key gets its own rate
	// limiter (requires Redis backend), and adaptive backpressure suspends
	// only the key of the request that received the upstream 429.
	Key string `yaml:"key,omitempty" json:"key,omitempty"`

	// ExcludeIPs is a list of IPs/CIDRs that bypass this route's throttle entirely.
	// Useful for internal monitoring services or health checkers.
	ExcludeIPs []string `yaml:"exclude_ips,omitempty" json:"exclude_ips,omitempty"`

	// VIPOverrides allows specific API keys (identified by a header value)
	// to use an alternate throttling policy instead of the default one.
	VIPOverrides []VIPOverride `yaml:"vip_overrides,omitempty" json:"vip_overrides,omitempty"`

	// AdaptiveBackpressure enables upstream backpressure awareness.
	// When enabled, the router reads Retry-After / X-RateLimit-Reset headers
	// from upstream 429 responses and suspends the token bucket accordingly.
	AdaptiveBackpressure *AdaptiveBackpressureConfig `yaml:"adaptive_backpressure,omitempty" json:"adaptive_backpressure,omitempty"`

	// ClientLimitMode controls how the X-CSAR-Client-Limit header is handled.
	// "ignore" (default): header is logged at debug level only.
	// "advisory": header is logged and counted in metrics.
	// "enforce": header is used as an input signal for adaptive throttling.
	ClientLimitMode string `yaml:"client_limit_mode,omitempty" json:"client_limit_mode,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax.
//
// Supported:
//
//	x-csar-traffic: "standard-api"           → Use = "standard-api"
//	x-csar-traffic: { rps: 10, burst: 20 }   → inline fields
//	x-csar-traffic: { use: "heavy-task", max_wait: "60s" }  → policy ref + overrides
func (tc *TrafficConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		tc.Use = value.Value
		return nil
	}

	// Alias to avoid infinite recursion.
	type trafficAlias TrafficConfig
	var alias trafficAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	if alias.Selector != "" || alias.Profiles != nil {
		var fields map[string]any
		if err := value.Decode(&fields); err != nil {
			return err
		}
		if len(fields) != 2 || fields["selector"] == nil || fields["profiles"] == nil {
			return fmt.Errorf("selector requires only selector and profiles")
		}
	}
	if err := validateRateSyntax(value, "rps"); err != nil {
		return err
	}
	*tc = TrafficConfig(alias)
	return nil
}

// ThrottlingPolicy defines a named, reusable throttling configuration.
// Defined at the top-level throttling_policies map, referenced by name in routes.
type ThrottlingPolicy struct {
	Quotas []RequestQuota `yaml:"quotas,omitempty" json:"quotas,omitempty"`
	// RPS is the allowed requests per second.
	RPS float64 `yaml:"rate,omitempty" json:"rate,omitempty"`

	// Requests and Period are an alternative to RPS, normalized during resolution.
	Requests *int      `yaml:"requests,omitempty" json:"requests,omitempty"`
	Period   *Duration `yaml:"period,omitempty" json:"period,omitempty"`

	// Burst is the maximum burst size for the token bucket.
	Burst int `yaml:"burst" json:"burst"`

	// MaxWait is the maximum time a request can wait in the queue.
	MaxWait Duration `yaml:"max_wait,omitempty" json:"max_wait,omitempty"`

	// Backend selects the rate limiting implementation.
	// "local" (default), "redis", or "coordinator".
	Backend string `yaml:"backend,omitempty" json:"backend,omitempty"`

	// Key is a dynamic throttle key template for per-entity rate limiting.
	// Uses placeholders: {query.seller_id}, {header.X-API-Key}, {path.external_id}.
	Key string `yaml:"key,omitempty" json:"key,omitempty"`

	// ExcludeIPs is a list of IPs/CIDRs that bypass this throttle entirely.
	ExcludeIPs []string `yaml:"exclude_ips,omitempty" json:"exclude_ips,omitempty"`

	// VIPOverrides allows header-based policy switching for VIP clients.
	VIPOverrides []VIPOverride `yaml:"vip_overrides,omitempty" json:"vip_overrides,omitempty"`

	// AdaptiveBackpressure supplies the default upstream backpressure settings.
	// An inline route block replaces the whole policy block, including false values.
	AdaptiveBackpressure *AdaptiveBackpressureConfig `yaml:"adaptive_backpressure,omitempty" json:"adaptive_backpressure,omitempty"`

	// ClientLimitMode controls how the X-CSAR-Client-Limit header is handled.
	// "ignore" (default), "advisory", or "enforce".
	ClientLimitMode string `yaml:"client_limit_mode,omitempty" json:"client_limit_mode,omitempty"`
}

// GlobalThrottleConfig defines a global rate limit applied to all routes as a fallback.
// Uses a fast in-memory atomic counter (not Redis). Checked before per-route throttle.
type GlobalThrottleConfig struct {
	// RPS is the global requests per second limit across all routes.
	RPS float64 `yaml:"rate,omitempty" json:"rate,omitempty"`

	// Requests and Period are an alternative to RPS, normalized during resolution.
	Requests *int      `yaml:"requests,omitempty" json:"requests,omitempty"`
	Period   *Duration `yaml:"period,omitempty" json:"period,omitempty"`

	// Burst is the maximum burst size.
	Burst int `yaml:"burst" json:"burst"`

	// MaxWait is the maximum time a request can wait. Default: "0s" (reject immediately).
	MaxWait Duration `yaml:"max_wait,omitempty" json:"max_wait,omitempty"`
}

// VIPOverride maps a header value to an alternate throttling policy.
// When a request's header matches one of the Values, the alternate policy is used.
type VIPOverride struct {
	// Header is the HTTP header to check (e.g. "X-API-Key").
	Header string `yaml:"header" json:"header"`

	// Values maps header values to alternate throttling policy names.
	// Example: {"vip-key-123": "vip-unlimited", "partner-key": "partner-tier"}
	Values map[string]string `yaml:"values" json:"values"`
}

// ResilienceConfig configures circuit breaking.
type ResilienceConfig struct {
	// CircuitBreaker is the name of a circuit breaker profile.
	CircuitBreaker string `yaml:"circuit_breaker" json:"circuit_breaker"`
}

// ReadinessConfig configures the dependency-aware readiness probe.
type ReadinessConfig struct {
	// Enabled toggles the readiness endpoint. Default: true.
	Enabled bool `yaml:"enabled" json:"enabled"`

	// Path is the HTTP path for the readiness probe. Default: "/readiness".
	Path string `yaml:"path,omitempty" json:"path,omitempty"`

	// IncludeDetails includes per-check details in the response. Default: true.
	IncludeDetails *bool `yaml:"include_details,omitempty" json:"include_details,omitempty"`
}

// DebugHeadersConfig configures traceability and debug headers.
type DebugHeadersConfig struct {
	// Enabled toggles debug headers. Automatically disabled in prod unless explicitly set.
	Enabled bool `yaml:"enabled" json:"enabled"`

	// EmitRouteID emits X-CSAR-Route-ID with the matched route key. Default: true.
	EmitRouteID *bool `yaml:"emit_route_id,omitempty" json:"emit_route_id,omitempty"`

	// RequestIDHeader is the header name for request ID propagation. Default: "X-Request-ID".
	RequestIDHeader string `yaml:"request_id_header,omitempty" json:"request_id_header,omitempty"`
}

// ProtocolPolicy configures per-route SDK protocol behavior.
type ProtocolPolicy struct {
	// EmitWaitMS controls whether X-CSAR-Wait-MS is emitted on successful responses.
	// nil = global default (true).
	EmitWaitMS *bool `yaml:"emit_wait_ms,omitempty" json:"emit_wait_ms,omitempty"`

	// TransparentRetry controls whether transparent upstream 429 retry is enabled.
	// nil = use x-csar-retry.auto_retry_429.
	TransparentRetry *bool `yaml:"transparent_retry,omitempty" json:"transparent_retry,omitempty"`

	// EmitClientHint controls whether the server emits X-CSAR-Client-Limit guidance.
	// nil = global default.
	EmitClientHint *bool `yaml:"emit_client_hint,omitempty" json:"emit_client_hint,omitempty"`
}

// RetryConfig configures automatic retry for upstream requests.
// Only idempotent methods (GET, HEAD, OPTIONS by default) are retried.
//
// Supports bare string syntax for policy references:
//
//	x-csar-retry: "safe-retry"             # bare string → policy ref
//	x-csar-retry: { max_attempts: 3, ... } # inline object
//	x-csar-retry: { use: "safe-retry", max_attempts: 5 } # policy ref + overrides
type RetryConfig struct {
	// Use is an optional reference to a named retry_policies entry.
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// MaxAttempts is the maximum number of total attempts (including the original).
	// Omitted/zero defaults to 1; only values greater than 1 enable retries.
	MaxAttempts int `yaml:"max_attempts" json:"max_attempts"`

	// Backoff is the base delay between retries (exponential backoff with jitter).
	// Default: "1s".
	Backoff Duration `yaml:"backoff" json:"backoff"`

	// MaxBackoff is the maximum delay between retries.
	// Default: "10s".
	MaxBackoff Duration `yaml:"max_backoff,omitempty" json:"max_backoff,omitempty"`

	// RetryableStatusCodes is the set of HTTP status codes that trigger a retry.
	// Default: [502, 503, 504].
	RetryableStatusCodes []int `yaml:"retryable_status_codes,omitempty" json:"retryable_status_codes,omitempty"`

	// RetryableMethods is the set of HTTP methods eligible for retry.
	// Default: ["GET", "HEAD", "OPTIONS"].
	RetryableMethods []string `yaml:"retryable_methods,omitempty" json:"retryable_methods,omitempty"`

	// AutoRetry429 enables transparent internal retries for upstream 429 responses.
	// When true and the upstream provides Retry-After, the router holds the client
	// connection, sleeps for the upstream-specified delay, and retries internally.
	// The client receives a 200 without ever seeing the 429.
	AutoRetry429 bool `yaml:"auto_retry_429,omitempty" json:"auto_retry_429,omitempty"`

	// MaxInternalWait is the maximum time the router will hold a client connection
	// while waiting for an upstream backpressure period to pass.
	// If the upstream asks to wait longer than this, the router returns 503 + X-CSAR-Status.
	// Default: "30s".
	MaxInternalWait Duration `yaml:"max_internal_wait,omitempty" json:"max_internal_wait,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax for RetryConfig.
func (rc *RetryConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		rc.Use = value.Value
		return nil
	}
	type retryAlias RetryConfig
	var alias retryAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*rc = RetryConfig(alias)
	return nil
}

// AdaptiveBackpressureConfig configures upstream backpressure awareness.
// When enabled, the router reads rate-limit headers from upstream 429 responses
// and dynamically suspends the token bucket to avoid hammering the upstream.
type AdaptiveBackpressureConfig struct {
	// Enabled toggles adaptive backpressure.
	Enabled bool `yaml:"enabled" json:"enabled"`

	// RespectHeaders is the ordered list of response headers to check for wait time.
	// Default: ["Retry-After", "X-RateLimit-Reset"].
	RespectHeaders []string `yaml:"respect_headers,omitempty" json:"respect_headers,omitempty"`

	// SuspendBucket pauses token generation for the route when backpressure is detected.
	// Any incoming client requests during the suspension period wait in the queue
	// (up to their max_wait), preventing them from hitting the upstream.
	SuspendBucket bool `yaml:"suspend_bucket,omitempty" json:"suspend_bucket,omitempty"`

	// MaxBodyBuffer caps the request body size (in bytes) that the backpressure
	// middleware will buffer for transparent retry replay. Bodies larger than
	// this bypass interception entirely and are proxied directly.
	// Default: 10 MiB. Set to 0 to use the default.
	MaxBodyBuffer int64 `yaml:"max_body_buffer,omitempty" json:"max_body_buffer,omitempty"`
}

// AuthValidateConfig configures inbound JWT/JWKS validation (audit §3.3.1).
// When present on a route, CSAR validates the bearer token before proxying.
//
// Supports bare string syntax for policy references:
//
//	x-csar-authn-validate: "jwt-internal"          # bare string → policy ref
//	x-csar-authn-validate: { jwks_url: "...", ... } # inline object
type AuthValidateConfig struct {
	// Use is an optional reference to a named auth_validate_policies entry.
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// Mode selects the validation strategy: "" or "jwt" (default) performs local
	// JWT/JWKS validation; session and grant modes make authn subrequests.
	// "select" chooses exactly one terminal method by credential presence.
	Mode string `yaml:"mode,omitempty" json:"mode,omitempty"`

	// Methods are terminal authentication policies selected by credential presence.
	// Selection never retries a failed credential using another method.
	Methods []AuthValidateConfig `yaml:"methods,omitempty" json:"methods,omitempty"`

	// JWKSURL is the endpoint serving the JSON Web Key Set (jwt mode).
	// Example: "https://auth.example.com/.well-known/jwks.json"
	JWKSURL string `yaml:"jwks_url,omitempty" json:"jwks_url,omitempty"`

	// JWKSTLS is a reference to a backend_tls_policies entry for the
	// JWKS fetch HTTP client (jwt mode). Required when the JWKS endpoint
	// uses an internal CA (e.g. authn behind mTLS).
	JWKSTLS string `yaml:"jwks_tls,omitempty" json:"jwks_tls,omitempty"`

	// SessionEndpoint is the URL called via subrequest in session mode.
	// Example: "https://authn:8081/auth/validate"
	SessionEndpoint string `yaml:"session_endpoint,omitempty" json:"session_endpoint,omitempty"`

	// SessionTLS is a reference to a backend_tls_policies entry for the
	// subrequest HTTP client in session mode.
	SessionTLS string `yaml:"session_tls,omitempty" json:"session_tls,omitempty"`

	// IntrospectionEndpoint and IntrospectionTLS select the issuer and transport
	// for opaque credentials. Delegation requires verified mutual TLS.
	IntrospectionEndpoint string `yaml:"introspection_endpoint,omitempty" json:"introspection_endpoint,omitempty"`
	IntrospectionTLS      string `yaml:"introspection_tls,omitempty" json:"introspection_tls,omitempty"`

	// RequiredScope binds the credential to the route operation.
	RequiredScope string `yaml:"required_scope,omitempty" json:"required_scope,omitempty"`
	// AccountScopeAnyOf is ordered account admission, never resource authority.
	// Nil retains required_scope; a present empty list is invalid.
	AccountScopeAnyOf []string `yaml:"account_scope_any_of,omitempty" json:"account_scope_any_of,omitempty"`
	// SnapshotAccountScopeVersion is transport evidence, never a YAML default.
	SnapshotAccountScopeVersion *uint32 `yaml:"-" json:"-"`
	CredentialProfile           string  `yaml:"credential_profile,omitempty" json:"credential_profile,omitempty"`
	ResourceNamespace           string  `yaml:"resource_namespace,omitempty" json:"resource_namespace,omitempty"`
	// ResourcePathParam identifies the matched route parameter for grant-resource.
	ResourcePathParam string `yaml:"resource_path_param,omitempty" json:"resource_path_param,omitempty"`

	// ForwardHeaders lists response headers to copy from the session
	// validation response into the proxied request (session mode).
	ForwardHeaders []string `yaml:"forward_headers,omitempty" json:"forward_headers,omitempty"`

	// Issuer, if set, validates the "iss" claim matches (jwt mode).
	Issuer string `yaml:"issuer,omitempty" json:"issuer,omitempty"`

	// Audiences lists accepted JWT audiences. Delegation requires exactly one audience.
	Audiences []string `yaml:"audiences,omitempty" json:"audiences,omitempty"`

	// HeaderName is the HTTP header carrying the token. Default: "X-Csar-Authorization".
	HeaderName string `yaml:"header_name,omitempty" json:"header_name,omitempty"`

	// TokenPrefix is stripped from the header value before parsing.
	// Default: "Bearer " (with trailing space).
	TokenPrefix string `yaml:"token_prefix,omitempty" json:"token_prefix,omitempty"`

	// CacheTTL controls how long JWKS keys / session validation results are cached.
	// Default: 5m for jwt mode, 30s for session mode.
	CacheTTL Duration `yaml:"cache_ttl,omitempty" json:"cache_ttl,omitempty"`

	// RequiredClaims specifies claim key=value pairs that must be present (jwt mode).
	// Example: {"role": "admin"}
	RequiredClaims map[string]string `yaml:"required_claims,omitempty" json:"required_claims,omitempty"`

	// ForwardClaims copies specified JWT claims into request headers
	// before proxying. Map key = claim name, value = header name (jwt mode).
	// Example: {"sub": "X-User-ID", "email": "X-User-Email"}
	ForwardClaims map[string]string `yaml:"forward_claims,omitempty" json:"forward_claims,omitempty"`

	// CookieName, if set, reads the token/session ID from the named cookie
	// instead of a request header. Used in both jwt and session modes.
	CookieName string `yaml:"cookie_name,omitempty" json:"cookie_name,omitempty"`

	// IssueTokens asks csar-authn to mint named route-token profiles during
	// session validation and inject them into upstream request headers.
	IssueTokens []IssueTokenConfig `yaml:"issue_tokens,omitempty" json:"issue_tokens,omitempty"`
}

// IssueTokenConfig configures one authn-managed route token injection.
type IssueTokenConfig struct {
	Profile        string `yaml:"profile" json:"profile"`
	InjectHeader   string `yaml:"inject_header" json:"inject_header"`
	InjectFormat   string `yaml:"inject_format,omitempty" json:"inject_format,omitempty"`
	OnMissingClaim string `yaml:"on_missing_claim,omitempty" json:"on_missing_claim,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax for AuthValidateConfig.
func (av *AuthValidateConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		av.Use = value.Value
		return nil
	}
	if value.Kind == yaml.MappingNode {
		alternatives, required := false, false
		for i := 0; i+1 < len(value.Content); i += 2 {
			switch value.Content[i].Value {
			case "account_scope_any_of":
				alternatives = true
				if value.Content[i+1].Tag == "!!null" {
					return fmt.Errorf("account_scope_any_of must be a nonempty scope list")
				}
			case "required_scope":
				required = true
			}
		}
		if alternatives && required {
			return fmt.Errorf("account_scope_any_of and required_scope are mutually exclusive")
		}
	}
	type avAlias AuthValidateConfig
	var alias avAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*av = AuthValidateConfig(alias)
	return nil
}

// RedactConfig configures response payload redaction / DLP (audit §3.3.2).
// Matching JSON fields are masked before the response is returned to the client.
//
// Supports bare string syntax for policy references:
//
//	x-csar-redact: "pii-mask"                    # bare string → policy ref
//	x-csar-redact: { fields: ["email"], ... }    # inline object
type RedactConfig struct {
	// Use is an optional reference to a named redact_policies entry.
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// Fields is a list of JSON field paths to redact.
	// Supports dot notation (e.g. "user.email", "data.ssn").
	// Nested wildcards: "users.*.email" redacts email in every array element.
	Fields []string `yaml:"fields" json:"fields"`

	// Mask is the replacement string. Default: "***REDACTED***".
	Mask string `yaml:"mask,omitempty" json:"mask,omitempty"`

	// Enabled allows disabling redaction without removing the config.
	// Default: true (if the block is present, redaction is on).
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
}

// IsEnabled returns true if redaction is active.
func (rc *RedactConfig) IsEnabled() bool {
	if rc.Enabled == nil {
		return true // default when block is present
	}
	return *rc.Enabled
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax for RedactConfig.
func (rc *RedactConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		rc.Use = value.Value
		return nil
	}
	type redactAlias RedactConfig
	var alias redactAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*rc = RedactConfig(alias)
	return nil
}

// TenantConfig configures multi-tenant routing (audit §3.3.3).
// A tenant identifier is extracted from headers and used to select
// a backend from the Backends map.
type TenantConfig struct {
	// Header is the HTTP header used to identify the tenant.
	// Common choices: "Host", "X-Tenant-ID".
	Header string `yaml:"header" json:"header"`

	// Backends maps tenant identifiers to target URLs.
	// Example: {"acme": "https://api-acme.example.com", "globex": "https://api-globex.example.com"}
	Backends map[string]string `yaml:"backends" json:"backends"`

	// Default is the fallback target URL when no tenant header matches.
	// If empty, unmatched tenants receive 404.
	Default string `yaml:"default,omitempty" json:"default,omitempty"`
}

// CORSConfig configures Cross-Origin Resource Sharing (CORS) for a route.
// When present, CSAR automatically handles preflight OPTIONS requests
// and injects CORS headers into responses.
//
// Supports bare string syntax for policy references:
//
//	x-csar-cors: "standard-cors"                         # bare string → policy ref
//	x-csar-cors: { allowed_origins: ["*"], ... }         # inline object
type CORSConfig struct {
	// Use is an optional reference to a named cors_policies entry.
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// AllowedOrigins is the list of allowed origins.
	// Use "*" to allow all origins (not recommended for production).
	AllowedOrigins []string `yaml:"allowed_origins" json:"allowed_origins"`

	// AllowedMethods is the list of allowed HTTP methods.
	// Default: ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"].
	AllowedMethods []string `yaml:"allowed_methods,omitempty" json:"allowed_methods,omitempty"`

	// AllowedHeaders is the list of allowed request headers.
	// Default: ["Content-Type", "Authorization"].
	AllowedHeaders []string `yaml:"allowed_headers,omitempty" json:"allowed_headers,omitempty"`

	// ExposedHeaders is the list of headers exposed to the browser.
	ExposedHeaders []string `yaml:"exposed_headers,omitempty" json:"exposed_headers,omitempty"`

	// AllowCredentials indicates whether the request can include cookies.
	AllowCredentials bool `yaml:"allow_credentials,omitempty" json:"allow_credentials,omitempty"`

	// MaxAge is the max time (in seconds) a preflight response can be cached.
	// Default: 86400 (24 hours).
	MaxAge int `yaml:"max_age,omitempty" json:"max_age,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax for CORSConfig.
func (cc *CORSConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		cc.Use = value.Value
		return nil
	}
	type corsAlias CORSConfig
	var alias corsAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*cc = CORSConfig(alias)
	return nil
}

// CacheConfig configures HTTP response caching for a route.
// Caches responses from idempotent methods respecting Cache-Control / ETag.
type CacheConfig struct {
	// Use is an optional reference to a named cache_policies entry.
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// Enabled allows disabling caching without removing the config.
	// Default: true (if the block is present, caching is on).
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`

	// Store selects the cache backend: "memory" (default) or "redis".
	Store string `yaml:"store,omitempty" json:"store,omitempty"`

	// Key is a dynamic cache-key template. Supports {method}, {path},
	// {raw_path}, {query.*}, {path.*}, {header.*}, {tenant}, and {subject}.
	Key string `yaml:"key,omitempty" json:"key,omitempty"`

	// FailMode controls cache store failure behavior. Only "bypass" is supported.
	// Default: "bypass".
	FailMode string `yaml:"fail_mode,omitempty" json:"fail_mode,omitempty"`

	// OperationTimeout bounds cache store operations. Default: "75ms".
	OperationTimeout Duration `yaml:"operation_timeout,omitempty" json:"operation_timeout,omitempty"`

	// TTL is the default cache TTL if no Cache-Control header is present.
	// Default: "5m".
	TTL Duration `yaml:"ttl,omitempty" json:"ttl,omitempty"`

	// TTLJitter reduces the selected TTL by a bounded amount to avoid synchronized expiry.
	// Supports a duration ("5m") or percentage ("10%"). Jitter never extends TTL.
	TTLJitter string `yaml:"ttl_jitter,omitempty" json:"ttl_jitter,omitempty"`

	// TTLRules conditionally override TTL for specific request patterns.
	TTLRules []CacheTTLRule `yaml:"ttl_rules,omitempty" json:"ttl_rules,omitempty"`

	// KeyQuery adds a normalized query-string component to the cache key.
	KeyQuery *CacheKeyQueryConfig `yaml:"key_query,omitempty" json:"key_query,omitempty"`

	// StaleIfError serves expired entries for this duration when upstream refresh fails.
	StaleIfError Duration `yaml:"stale_if_error,omitempty" json:"stale_if_error,omitempty"`

	// StaleWhileRevalidate serves expired entries for this duration while refreshing.
	StaleWhileRevalidate Duration `yaml:"stale_while_revalidate,omitempty" json:"stale_while_revalidate,omitempty"`

	// ContentTypes limits cache writes to matching response Content-Type values.
	ContentTypes []string `yaml:"content_types,omitempty" json:"content_types,omitempty"`

	// ResponseTTLRules conditionally override TTL based on upstream response headers.
	ResponseTTLRules []CacheResponseTTLRule `yaml:"response_ttl_rules,omitempty" json:"response_ttl_rules,omitempty"`

	// ResponseTags adds tags derived from trusted upstream response headers.
	ResponseTags []CacheResponseTag `yaml:"response_tags,omitempty" json:"response_tags,omitempty"`

	// Namespaces are dynamic namespace templates. Their versions are included in cache keys.
	Namespaces []string `yaml:"namespaces,omitempty" json:"namespaces,omitempty"`

	// Bypass configures authorized cache bypass headers.
	Bypass *CacheBypassConfig `yaml:"bypass,omitempty" json:"bypass,omitempty"`

	// Coalesce configures request coalescing on cache misses.
	Coalesce *CacheCoalesceConfig `yaml:"coalesce,omitempty" json:"coalesce,omitempty"`

	// Tags are dynamic invalidation tags attached to stored responses.
	Tags []string `yaml:"tags,omitempty" json:"tags,omitempty"`

	// VaryHeaders is the explicit set of request headers included in the cache key.
	VaryHeaders []string `yaml:"vary_headers,omitempty" json:"vary_headers,omitempty"`

	// MaxEntries is the maximum number of cached responses.
	// Default: 1000. Uses LRU eviction.
	MaxEntries int `yaml:"max_entries,omitempty" json:"max_entries,omitempty"`

	// MaxBodySize is the maximum response body size to cache (in bytes).
	// Responses larger than this are not cached. Default: 1MB.
	MaxBodySize int64 `yaml:"max_body_size,omitempty" json:"max_body_size,omitempty"`

	// MaxRequestBodySize bounds POST bodies buffered for cache keys.
	// Larger requests bypass caching. Default: 64 KiB.
	MaxRequestBodySize int64 `yaml:"max_request_body_size,omitempty" json:"max_request_body_size,omitempty"`

	// Methods is the set of HTTP methods to cache.
	// Default: ["GET", "HEAD"].
	Methods []string `yaml:"methods,omitempty" json:"methods,omitempty"`

	// CacheStatuses is the set of upstream response statuses eligible for caching.
	// Supports exact statuses ("200") and classes ("2xx"). Default: ["200"].
	CacheStatuses []string `yaml:"cache_statuses,omitempty" json:"cache_statuses,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax for CacheConfig.
func (cc *CacheConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		cc.Use = value.Value
		return nil
	}
	type cacheAlias CacheConfig
	var alias cacheAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*cc = CacheConfig(alias)
	return nil
}

// IsEnabled returns true if caching is active.
func (cc *CacheConfig) IsEnabled() bool {
	if cc.Enabled == nil {
		return true
	}
	return *cc.Enabled
}

// CacheTTLRule conditionally overrides cache TTL.
type CacheTTLRule struct {
	// When is the supported condition. Currently: "query.date_range_contains_today".
	When string `yaml:"when" json:"when"`

	// From is the query parameter containing the start date. Default: "date_from".
	From string `yaml:"from,omitempty" json:"from,omitempty"`

	// To is the query parameter containing the end date. Default: "date_to".
	To string `yaml:"to,omitempty" json:"to,omitempty"`

	// TTL is the TTL used when the rule matches.
	TTL Duration `yaml:"ttl" json:"ttl"`
}

// CacheKeyQueryConfig configures normalized query params appended to the cache key.
type CacheKeyQueryConfig struct {
	Include   []string `yaml:"include,omitempty" json:"include,omitempty"`
	Exclude   []string `yaml:"exclude,omitempty" json:"exclude,omitempty"`
	Sort      bool     `yaml:"sort,omitempty" json:"sort,omitempty"`
	DropEmpty bool     `yaml:"drop_empty,omitempty" json:"drop_empty,omitempty"`
}

// CacheResponseTTLRule conditionally overrides TTL based on upstream response metadata.
type CacheResponseTTLRule struct {
	When   string   `yaml:"when" json:"when"`
	Header string   `yaml:"header,omitempty" json:"header,omitempty"`
	Value  string   `yaml:"value,omitempty" json:"value,omitempty"`
	TTL    Duration `yaml:"ttl" json:"ttl"`
}

// CacheResponseTag derives cache tags from upstream response headers.
type CacheResponseTag struct {
	Header string `yaml:"header" json:"header"`
	Prefix string `yaml:"prefix,omitempty" json:"prefix,omitempty"`
}

// CacheBypassConfig configures authorized cache bypass controls.
type CacheBypassConfig struct {
	Headers []CacheBypassHeader `yaml:"headers,omitempty" json:"headers,omitempty"`
}

// CacheBypassHeader configures one cache-bypass request header.
type CacheBypassHeader struct {
	Name                string `yaml:"name" json:"name"`
	Value               string `yaml:"value,omitempty" json:"value,omitempty"`
	RequireGatewayScope string `yaml:"require_gateway_scope,omitempty" json:"require_gateway_scope,omitempty"`
}

// CacheCoalesceConfig configures request coalescing for cache misses.
type CacheCoalesceConfig struct {
	Enabled           bool     `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Wait              Duration `yaml:"wait,omitempty" json:"wait,omitempty"`
	WaitTimeoutStatus int      `yaml:"wait_timeout_status,omitempty" json:"wait_timeout_status,omitempty"`
}

// CacheInvalidationConfig configures tag-based response cache invalidation.
type CacheInvalidationConfig struct {
	// Use is an optional reference to a named cache_invalidation_policies entry.
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// Enabled allows disabling invalidation without removing the config.
	// Default: true (if the block is present, invalidation is on).
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`

	// Store limits invalidation to a store: "memory", "redis", or empty for all stores.
	Store string `yaml:"store,omitempty" json:"store,omitempty"`

	// OperationTimeout bounds cache store operations. Default: "75ms".
	OperationTimeout Duration `yaml:"operation_timeout,omitempty" json:"operation_timeout,omitempty"`

	// Tags are dynamic invalidation tag templates.
	Tags []string `yaml:"tags,omitempty" json:"tags,omitempty"`

	// BumpNamespaces are dynamic namespace templates whose versions are incremented on invalidation.
	BumpNamespaces []string `yaml:"bump_namespaces,omitempty" json:"bump_namespaces,omitempty"`

	// Debounce batches duplicate invalidations for the same rendered tag or namespace.
	Debounce Duration `yaml:"debounce,omitempty" json:"debounce,omitempty"`

	// OnStatus controls which upstream statuses trigger invalidation.
	// Supports exact statuses ("200") and classes ("2xx"). Default: ["2xx"].
	OnStatus []string `yaml:"on_status,omitempty" json:"on_status,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax for CacheInvalidationConfig.
func (ci *CacheInvalidationConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		ci.Use = value.Value
		return nil
	}
	type invalidationAlias CacheInvalidationConfig
	var alias invalidationAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*ci = CacheInvalidationConfig(alias)
	return nil
}

// IsEnabled returns true if cache invalidation is active.
func (ci *CacheInvalidationConfig) IsEnabled() bool {
	if ci.Enabled == nil {
		return true
	}
	return *ci.Enabled
}

// SSRFConfig configures SSRF protection for the proxy.
type SSRFConfig struct {
	// BlockPrivate blocks connections to RFC 1918 private subnets.
	// Default: true.
	BlockPrivate *bool `yaml:"block_private" json:"block_private"`

	// BlockLoopback blocks connections to loopback addresses (127.0.0.0/8, ::1).
	// Default: true.
	BlockLoopback *bool `yaml:"block_loopback" json:"block_loopback"`

	// BlockLinkLocal blocks connections to link-local addresses (169.254.0.0/16, fe80::/10).
	// Default: true.
	BlockLinkLocal *bool `yaml:"block_link_local" json:"block_link_local"`

	// BlockMetadata blocks connections to cloud metadata endpoints (169.254.169.254).
	// Default: true.
	BlockMetadata *bool `yaml:"block_metadata" json:"block_metadata"`

	// AllowedInternalHosts is an explicit allowlist of internal hosts that may be accessed.
	AllowedInternalHosts []string `yaml:"allowed_internal_hosts,omitempty" json:"allowed_internal_hosts,omitempty"`
}

// IsBlockPrivate returns whether private subnet blocking is enabled.
func (s *SSRFConfig) IsBlockPrivate() bool {
	if s.BlockPrivate == nil {
		return true
	}
	return *s.BlockPrivate
}

// IsBlockLoopback returns whether loopback blocking is enabled.
func (s *SSRFConfig) IsBlockLoopback() bool {
	if s.BlockLoopback == nil {
		return true
	}
	return *s.BlockLoopback
}

// IsBlockLinkLocal returns whether link-local blocking is enabled.
func (s *SSRFConfig) IsBlockLinkLocal() bool {
	if s.BlockLinkLocal == nil {
		return true
	}
	return *s.BlockLinkLocal
}

// IsBlockMetadata returns whether metadata endpoint blocking is enabled.
func (s *SSRFConfig) IsBlockMetadata() bool {
	if s.BlockMetadata == nil {
		return true
	}
	return *s.BlockMetadata
}

// RedisConfig configures a Redis connection for distributed router policies.
type RedisConfig struct {
	// Address is the Redis server address (e.g. "localhost:6379").
	Address string `yaml:"address" json:"address"`

	// Password is the Redis AUTH password (optional).
	Password logging.Secret `yaml:"password,omitempty" json:"password,omitempty"`

	// DB is the Redis database number (default: 0).
	DB int `yaml:"db,omitempty" json:"db,omitempty"`

	// KeyPrefix is the prefix for all Redis-backed router policy keys.
	// Rate limiting and response caching add their own sub-prefixes.
	KeyPrefix string `yaml:"key_prefix,omitempty" json:"key_prefix,omitempty"`
}

// CircuitBreakerProfile defines a named circuit breaker configuration.
type CircuitBreakerProfile struct {
	// MaxRequests is the maximum number of requests allowed in half-open state.
	MaxRequests uint32 `yaml:"max_requests" json:"max_requests"`

	// Interval is the cyclic period of the closed state for clearing internal counts.
	Interval Duration `yaml:"interval" json:"interval"`

	// Timeout is the period of the open state, after which the state becomes half-open.
	Timeout Duration `yaml:"timeout" json:"timeout"`

	// FailureThreshold is the number of failures before opening the circuit.
	FailureThreshold uint32 `yaml:"failure_threshold" json:"failure_threshold"`
}

// Duration is a type alias for the shared configutil.Duration.
type Duration = configutil.Duration

// RouteKey uniquely identifies a route by path and method.
type RouteKey struct {
	Path   string
	Method string
}

// FlatRoutes returns a flat list of all routes with their path and method for easy iteration.
func (c *Config) FlatRoutes() []FlatRoute {
	var routes []FlatRoute
	for path, methods := range c.Paths {
		for method := range methods {
			route := methods[method]
			routes = append(routes, FlatRoute{
				Path:   path,
				Method: method,
				Route:  route,
			})
		}
	}
	return routes
}

// HasSecureRoutes returns true if any route has x-csar-security configuration.
// Used by the bootstrap to decide whether an AuthInjector must be wired in.
func (c *Config) HasSecureRoutes() bool {
	for _, methods := range c.Paths {
		for method := range methods {
			route := methods[method]
			for _, sec := range route.Security {
				if sec.InjectHeader != "" {
					return true
				}
			}
		}
	}
	return false
}

// FlatRoute is a denormalized route for easy iteration.
type FlatRoute struct {
	Path   string
	Method string
	Route  RouteConfig
}

// AuthzClientConfig configures the gRPC connection to the csar-authz service.
type AuthzClientConfig struct {
	// Address is the gRPC address of the csar-authz service (e.g. "localhost:9091").
	Address string `yaml:"address" json:"address"`

	// TLS settings for the csar → csar-authz gRPC connection.
	CAFile   string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`
	CertFile string `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty" json:"key_file,omitempty"`

	// AllowInsecure permits plaintext gRPC to csar-authz (dev only).
	AllowInsecure bool `yaml:"allow_insecure,omitempty" json:"allow_insecure,omitempty"`

	// Timeout is the per-call deadline for CheckAccess RPCs. Default: "500ms".
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// AuditClientConfig configures the gRPC connection to the csar-audit ingest service.
type AuditClientConfig struct {
	// Address is the gRPC address of csar-audit (e.g. "localhost:9084").
	Address string `yaml:"address" json:"address"`

	// Capture holds global defaults for request-body audit capture.
	Capture *AuditCaptureConfig `yaml:"capture,omitempty" json:"capture,omitempty"`

	// TLS settings for the csar → csar-audit gRPC connection.
	CAFile   string `yaml:"ca_file,omitempty" json:"ca_file,omitempty"`
	CertFile string `yaml:"cert_file,omitempty" json:"cert_file,omitempty"`
	KeyFile  string `yaml:"key_file,omitempty" json:"key_file,omitempty"`

	// AllowInsecure permits plaintext gRPC to csar-audit (dev only).
	AllowInsecure bool `yaml:"allow_insecure,omitempty" json:"allow_insecure,omitempty"`

	// Timeout is the per-call deadline for RecordEvents RPCs. Default: "500ms".
	Timeout Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// AuditCaptureConfig configures redacted request payload capture for router audit.
//
// Supports bare string syntax for policy references:
//
//	x-csar-audit-capture: "seller-mutation-audit"
//	x-csar-audit-capture: { use: "seller-mutation-audit", max_bytes: 4096 }
type AuditCaptureConfig struct {
	// Response is errors by default, off, or summary (private operation metadata, no upstream bodies/queries).
	Response         string `yaml:"response,omitempty" json:"response,omitempty"`
	ResponseMaxBytes int64  `yaml:"response_max_bytes,omitempty" json:"response_max_bytes,omitempty"`
	// Use references a named audit_capture_policies entry.
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// Request enables request body capture when true.
	Request *bool `yaml:"request,omitempty" json:"request,omitempty"`

	// MaxBytes caps stored request body size. Default: 16384.
	MaxBytes int64 `yaml:"max_bytes,omitempty" json:"max_bytes,omitempty"`

	// Redact references a redact_policies entry for extra dot-path fields.
	Redact string `yaml:"redact,omitempty" json:"redact,omitempty"`

	// Fields lists extra dot-path fields to redact (DLP syntax).
	Fields []string `yaml:"fields,omitempty" json:"fields,omitempty"`

	// SensitiveFields merges with built-in sensitive key patterns.
	SensitiveFields []string `yaml:"sensitive_fields,omitempty" json:"sensitive_fields,omitempty"`

	// IncludeQuery captures redacted query params in metadata (default true).
	IncludeQuery *bool `yaml:"include_query,omitempty" json:"include_query,omitempty"`

	// Mask replaces redacted values. Default: "[REDACTED]".
	Mask string `yaml:"mask,omitempty" json:"mask,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax.
func (ac *AuditCaptureConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		ac.Use = value.Value
		return nil
	}
	type captureAlias AuditCaptureConfig
	var alias captureAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*ac = AuditCaptureConfig(alias)
	return nil
}

// AuthzRouteConfig configures per-route authorization via csar-authz.
// Placeholders use the same syntax as token_ref: {header.X-User-Id}, {query.id}, {path.id}.
//
// Supports bare string syntax for policy references:
//
//	x-csar-authz: "tenant-docs"                       # bare string → policy ref
//	x-csar-authz: { subject: "{header.X-User-Id}", ... } # inline object
//	x-csar-authz: { use: "tenant-docs", action: "write" } # policy ref + overrides
//
// A route (or a named policy) may instead list alternatives; the first branch
// that csar-authz allows grants access. This is how one route admits both
// tenant members and platform-wide staff with different checks:
//
//	x-csar-authz:
//	  any_of: ["campaign-tenant-read", "campaign-platform-read"]
//
// Branches are terminal: a branch may reference a terminal policy or be an
// inline object, but may not itself contain any_of.
type AuthzRouteConfig struct {
	// Use is an optional reference to a named authz_policies entry.
	// When set, all other fields are inherited from the policy; any
	// inline fields override the policy's values (shallow merge).
	Use string `yaml:"use,omitempty" json:"use,omitempty"`

	// AnyOf lists alternative checks evaluated in order. Access is granted by
	// the first branch csar-authz allows. When set, the terminal fields
	// (subject, resource, action, scope_type, scope_id) must be empty.
	AnyOf []AuthzRouteConfig `yaml:"any_of,omitempty" json:"any_of,omitempty"`

	// PolicyName is the resolved name of the policy (or any_of branch) this
	// config came from. It is reported to backends as X-Gateway-Authz-Policy.
	// ResolveAuthzPolicies fills it from the referenced policy name; a compiled
	// config (csar-helper inspect, coordinator snapshot) carries it explicitly
	// so the name survives the loss of the "use" reference.
	PolicyName string `yaml:"policy_name,omitempty" json:"policy_name,omitempty"`

	// Subject is the principal identifier. Example: "{header.X-User-Id}".
	Subject string `yaml:"subject,omitempty" json:"subject,omitempty"`

	// Resource is the target resource path. Example: "document:{path.id}".
	Resource string `yaml:"resource,omitempty" json:"resource,omitempty"`

	// Action is the operation being performed. Example: "read".
	Action string `yaml:"action,omitempty" json:"action,omitempty"`

	// ScopeType is the assignment scope: "platform" or "tenant".
	ScopeType string `yaml:"scope_type,omitempty" json:"scope_type,omitempty"`

	// ScopeID identifies the scope instance. Example: "{header.X-Tenant-Id}".
	ScopeID string `yaml:"scope_id,omitempty" json:"scope_id,omitempty"`

	// StripHeaders lists headers to unconditionally remove from client requests
	// before calling csar-authz (prevents spoofing). Example: ["X-User-Roles", "X-Authz-Decision"].
	StripHeaders []string `yaml:"strip_headers,omitempty" json:"strip_headers,omitempty"`
}

// UnmarshalYAML handles bare string (policy reference) and inline object syntax for AuthzRouteConfig.
func (a *AuthzRouteConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.ScalarNode {
		a.Use = value.Value
		return nil
	}
	type authzAlias AuthzRouteConfig
	var alias authzAlias
	if err := value.Decode(&alias); err != nil {
		return err
	}
	*a = AuthzRouteConfig(alias)
	return nil
}

// IsComposite reports whether this config is an any_of list rather than a
// single terminal check.
func (a *AuthzRouteConfig) IsComposite() bool {
	return len(a.AnyOf) > 0
}

// Branches returns the terminal checks to evaluate: the any_of branches for a
// composite config, or the config itself.
func (a *AuthzRouteConfig) Branches() []AuthzRouteConfig {
	if a.IsComposite() {
		return a.AnyOf
	}
	return []AuthzRouteConfig{*a}
}

// hasTerminalFields reports whether any single-check field is set.
func (a *AuthzRouteConfig) hasTerminalFields() bool {
	return a.Subject != "" || a.Resource != "" || a.Action != "" || a.ScopeType != "" || a.ScopeID != ""
}
