// Package protoconv converts between gRPC proto messages and config types.
//
// ProtoToConfig reconstructs a config.Config from a FullConfigSnapshot
// received over the coordinator gRPC stream, enabling routers to rebuild
// their routing tables from coordinator-pushed configuration.
package protoconv

import (
	"strings"

	"github.com/ledatu/csar-core/configutil"
	throttlev1 "github.com/ledatu/csar-proto/csar/throttle/v1"
	"github.com/ledatu/csar/internal/config"
	csarv1 "github.com/ledatu/csar/proto/csar/v1"
	"google.golang.org/protobuf/types/known/durationpb"
)

// FullSnapshotToConfig converts a FullConfigSnapshot proto message into
// a config.Config suitable for building a router.Router.
func FullSnapshotToConfig(snap *csarv1.FullConfigSnapshot) *config.Config {
	cfg := &config.Config{
		Paths:               make(map[string]config.PathConfig),
		OriginPolicyVersion: snap.GetOriginPolicyVersion(),
		PolicyVersions:      snap.GetPolicyVersions(),
	}

	for _, r := range snap.GetRoutes() {
		if snap.GetPolicyVersions()[config.AccountOriginCapability] == 1 && r.OriginBinding == nil {
			cfg.SnapshotOriginBindingMissing = true
		}
		rc := protoToRouteConfig(r)
		method := strings.ToLower(r.GetMethod())
		path := r.GetPath()

		if _, ok := cfg.Paths[path]; !ok {
			cfg.Paths[path] = make(config.PathConfig)
		}
		cfg.Paths[path][method] = rc
	}

	cfg.CircuitBreakers = protoToCircuitBreakers(snap.GetCircuitBreakers())
	cfg.SecurityProfiles = protoToSecurityProfiles(snap.GetSecurityProfiles())
	cfg.ThrottlingPolicies = protoToThrottlingPolicies(snap.GetThrottlingPolicies())
	cfg.CORSPolicies = protoToCORSPolicies(snap.GetCorsPolicies())
	cfg.RetryPolicies = protoToRetryPolicies(snap.GetRetryPolicies())
	cfg.RedactPolicies = protoToRedactPolicies(snap.GetRedactPolicies())
	cfg.AuditCapturePolicies = protoToAuditCapturePolicies(snap.GetAuditCapturePolicies())
	cfg.AuthValidatePolicies = protoToAuthValidatePolicies(snap.GetAuthValidatePolicies())
	cfg.AuthzPolicies = protoToAuthzPolicies(snap.GetAuthzPolicies())
	cfg.BackendTLSPolicies = protoToBackendTLSPolicies(snap.GetBackendTlsPolicies())
	cfg.BackendPools = protoToBackendPools(snap.GetBackendPools())
	cfg.CachePolicies = protoToCachePoliciesMap(snap.GetCachePolicies())
	cfg.CacheInvalidationPolicies = protoToCacheInvalidationPoliciesMap(snap.GetCacheInvalidationPolicies())

	if gt := snap.GetGlobalThrottle(); gt != nil {
		cfg.GlobalThrottle = &config.GlobalThrottleConfig{
			RPS:     gt.GetRps(),
			Burst:   int(gt.GetBurst()),
			MaxWait: configutil.Duration{Duration: gt.GetMaxWait().AsDuration()},
		}
	}

	if dh := snap.GetDebugHeaders(); dh != nil {
		cfg.DebugHeaders = protoToDebugHeaders(dh)
	}

	if ac := snap.GetGlobalAccessControl(); ac != nil {
		cfg.AccessControl = protoToAccessControl(ac)
	}
	if ssrf := snap.GetSsrfProtection(); ssrf != nil {
		cfg.SSRF = &config.SSRFConfig{
			BlockPrivate:         ssrf.BlockPrivate,
			BlockLoopback:        ssrf.BlockLoopback,
			BlockLinkLocal:       ssrf.BlockLinkLocal,
			BlockMetadata:        ssrf.BlockMetadata,
			AllowedInternalHosts: append([]string(nil), ssrf.GetAllowedInternalHosts()...),
		}
	}
	if snap.RedisKeyPrefix != nil {
		cfg.Redis = &config.RedisConfig{KeyPrefix: snap.GetRedisKeyPrefix()}
	}

	return cfg
}

func protoToRouteConfig(r *csarv1.RouteConfig) config.RouteConfig {
	rc := config.RouteConfig{OriginReceiver: r.GetOriginReceiver(), OriginBinding: r.GetOriginBinding(), AuditRelease: r.GetAuditRelease()}
	if r.GetUsageBudgetName() != "" || r.UsageBudgetWindow != nil || r.GetUsageBudgetCaller() != 0 || r.GetUsageBudgetOwner() != 0 || r.GetUsageBudgetOwnerSeller() != 0 || r.GetUsageBudgetFleet() != 0 {
		rc.UsageBudget = &config.UsageBudgetConfig{Name: r.GetUsageBudgetName(), Window: config.Duration{Duration: r.GetUsageBudgetWindow().AsDuration()}, Caller: r.GetUsageBudgetCaller(), Owner: r.GetUsageBudgetOwner(), OwnerSeller: r.GetUsageBudgetOwnerSeller(), Fleet: r.GetUsageBudgetFleet()}
	}

	// Use full backend if available, else fall back to legacy target_url.
	if b := r.GetBackend(); b != nil {
		rc.Backend = protoToBackend(b)
	} else if r.GetTargetUrl() != "" {
		rc.Backend = config.BackendConfig{TargetURL: r.GetTargetUrl()}
	}

	// Securities (full list) takes precedence over legacy single security.
	if secs := r.GetSecurities(); len(secs) > 0 {
		rc.Security = make(config.SecurityConfigs, 0, len(secs))
		for _, s := range secs {
			rc.Security = append(rc.Security, protoToSecurity(s))
		}
	} else if s := r.GetSecurity(); s != nil {
		rc.Security = config.SecurityConfigs{protoToSecurity(s)}
	}

	// Traffic (full) takes precedence over legacy.
	if t := r.GetTrafficConfig(); t != nil {
		tc := protoToTraffic(t)
		rc.Traffic = &tc
	} else if t := r.GetTraffic(); t != nil {
		tc := protoToTraffic(t)
		rc.Traffic = &tc
	}

	if r.GetRetry() != nil {
		rc.Retry = protoToRetryConfig(r.GetRetry())
	}
	if r.GetRedact() != nil {
		rc.Redact = protoToRedactConfig(r.GetRedact())
	}
	if r.GetCors() != nil {
		rc.CORS = protoToCORSConfig(r.GetCors())
	}
	if r.GetTenant() != nil {
		rc.Tenant = protoToTenantConfig(r.GetTenant())
	}
	if r.GetCache() != nil {
		rc.Cache = protoToCacheConfig(r.GetCache())
	}
	if r.GetAuthValidate() != nil {
		rc.AuthValidate = protoToAuthValidateConfig(r.GetAuthValidate())
	}
	if r.GetAccess() != nil {
		rc.Access = protoToAccessControl(r.GetAccess())
	}

	// Resilience: prefer full message, fall back to legacy field.
	if res := r.GetResilience(); res != nil && res.GetCircuitBreaker() != "" {
		rc.Resilience = &config.ResilienceConfig{CircuitBreaker: res.GetCircuitBreaker()}
	} else if r.GetResilienceProfile() != "" {
		rc.Resilience = &config.ResilienceConfig{CircuitBreaker: r.GetResilienceProfile()}
	}

	if len(r.GetHeaders()) > 0 {
		rc.Headers = r.GetHeaders()
	}
	rc.MaxResponseSize = r.GetMaxResponseSize()
	if p := r.GetResponseCompression(); p != nil {
		rc.ResponseCompression = &config.ResponseCompressionConfig{Mode: p.GetMode(), MinBytes: p.GetMinBytes()}
	}
	if r.GetProtocol() != nil {
		rc.Protocol = protoToProtocol(r.GetProtocol())
	}
	if r.GetAuthz() != nil {
		rc.Authz = protoToAuthzRouteConfig(r.GetAuthz())
	}

	if mode := strings.TrimSpace(r.GetAuditMode()); mode != "" {
		if m, err := config.ParseAuditMode(mode); err == nil {
			rc.Audit = &m
		}
	} else if r.GetAuditSet() {
		if r.GetAudit() {
			m := config.AuditModeAll
			rc.Audit = &m
		} else {
			m := config.AuditModeOff
			rc.Audit = &m
		}
	}
	if r.GetAuditCapture() != nil {
		rc.AuditCapture = protoToAuditCaptureConfig(r.GetAuditCapture())
	}
	if r.GetCacheInvalidate() != nil {
		rc.CacheInvalidate = protoToCacheInvalidationConfig(r.GetCacheInvalidate())
	}

	return rc
}

func protoToBackend(b *csarv1.BackendConfigProto) config.BackendConfig {
	bc := config.BackendConfig{
		TLSServerName: b.GetTlsServerName(),
		TargetURL:     b.GetTargetUrl(),
		Targets:       b.GetTargets(),
		LoadBalancer:  b.GetLoadBalancer(),
		PathRewrite:   b.GetPathRewrite(),
		PathMode:      b.GetPathMode(),
		Pool:          b.GetPool(),
		Timeout:       durationFromProto(b.GetTimeout()),
	}
	if hc := b.GetHealthCheck(); hc != nil {
		bc.HealthCheck = &config.HealthCheckConfig{
			Enabled:            hc.GetEnabled(),
			Mode:               hc.GetMode(),
			Path:               hc.GetPath(),
			Interval:           configutil.Duration{Duration: hc.GetInterval().AsDuration()},
			Timeout:            configutil.Duration{Duration: hc.GetTimeout().AsDuration()},
			UnhealthyThreshold: int(hc.GetUnhealthyThreshold()),
			HealthyThreshold:   int(hc.GetHealthyThreshold()),
		}
	}
	if t := b.GetTls(); t != nil {
		bc.TLS = &config.BackendTLSConfig{
			InsecureSkipVerify: t.GetInsecureSkipVerify(),
			CAFile:             t.GetCaFile(),
			CertFile:           t.GetCertFile(),
			KeyFile:            t.GetKeyFile(),
		}
	}
	return bc
}

func protoToSecurity(s *csarv1.SecurityConfigProto) config.SecurityConfig {
	sc := config.SecurityConfig{
		Profile:      s.GetProfile(),
		KMSKeyID:     s.GetKmsKeyId(),
		TokenRef:     s.GetTokenRef(),
		TokenVersion: s.GetTokenVersion(),
		InjectHeader: s.GetInjectHeader(),
		InjectFormat: s.GetInjectFormat(),
		OnKMSError:   s.GetOnKmsError(),
	}
	if s.GetStripTokenParamsSet() {
		v := s.GetStripTokenParams()
		sc.StripTokenParams = &v
	}
	return sc
}

func protoToTraffic(t *csarv1.TrafficConfigProto) config.TrafficConfig {
	tc := config.TrafficConfig{
		Use:             t.GetUse(),
		RPS:             t.GetRps(),
		Burst:           int(t.GetBurst()),
		MaxWait:         configutil.Duration{Duration: t.GetMaxWait().AsDuration()},
		Backend:         t.GetBackend(),
		Key:             t.GetKey(),
		ExcludeIPs:      t.GetExcludeIps(),
		ClientLimitMode: t.GetClientLimitMode(),
		Quotas:          protoToQuotas(t.GetQuotas()),
	}
	if sel := t.GetSelection(); sel != nil {
		s := config.TrafficSelector{Scope: sel.GetScope(), RequirePath: sel.GetRequirePath(), Default: sel.GetDefaultProfile(), Attribute: config.TrafficAttribute{Source: sel.GetSource(), Name: sel.GetName(), Subject: sel.GetSubject(), MaxAge: configutil.Duration{Duration: sel.GetMaxAge().AsDuration()}}}
		for _, r := range sel.GetRules() {
			s.Rules = append(s.Rules, config.TrafficRule{Priority: int(r.GetPriority()), When: config.TrafficMatch{ScopeIn: r.GetScopeIn(), ValueIn: r.GetValueIn()}, Profile: r.GetProfile()})
		}
		tc.Selection = &config.TrafficSelection{Selector: s, Limits: map[string][]int{}}
		for key, limits := range sel.GetLimits() {
			for _, n := range limits.GetRequests() {
				tc.Selection.Limits[key] = append(tc.Selection.Limits[key], int(n))
			}
		}
	}
	if vips := t.GetVipOverrides(); len(vips) > 0 {
		tc.VIPOverrides = make([]config.VIPOverride, 0, len(vips))
		for _, v := range vips {
			tc.VIPOverrides = append(tc.VIPOverrides, config.VIPOverride{
				Header: v.GetHeader(),
				Values: v.GetValues(),
			})
		}
	}
	if abp := t.GetAdaptiveBackpressure(); abp != nil {
		tc.AdaptiveBackpressure = &config.AdaptiveBackpressureConfig{
			Enabled:        abp.GetEnabled(),
			RespectHeaders: abp.GetRespectHeaders(),
			SuspendBucket:  abp.GetSuspendBucket(),
			MaxBodyBuffer:  abp.GetMaxBodyBuffer(),
		}
	}
	return tc
}

func protoToRetryConfig(r *csarv1.RetryConfigProto) *config.RetryConfig {
	rc := &config.RetryConfig{
		Use:              r.GetUse(),
		MaxAttempts:      int(r.GetMaxAttempts()),
		Backoff:          configutil.Duration{Duration: r.GetBackoff().AsDuration()},
		MaxBackoff:       configutil.Duration{Duration: r.GetMaxBackoff().AsDuration()},
		AutoRetry429:     r.GetAutoRetry_429(),
		MaxInternalWait:  configutil.Duration{Duration: r.GetMaxInternalWait().AsDuration()},
		RetryableMethods: r.GetRetryableMethods(),
	}
	if codes := r.GetRetryableStatusCodes(); len(codes) > 0 {
		rc.RetryableStatusCodes = make([]int, len(codes))
		for i, code := range codes {
			rc.RetryableStatusCodes[i] = int(code)
		}
	}
	return rc
}

func protoToRedactConfig(r *csarv1.RedactConfigProto) *config.RedactConfig {
	rc := &config.RedactConfig{
		Use:    r.GetUse(),
		Fields: r.GetFields(),
		Mask:   r.GetMask(),
	}
	if r.GetEnabledSet() {
		v := r.GetEnabled()
		rc.Enabled = &v
	}
	return rc
}

func protoToCORSConfig(c *csarv1.CORSConfigProto) *config.CORSConfig {
	return &config.CORSConfig{
		Use:              c.GetUse(),
		AllowedOrigins:   c.GetAllowedOrigins(),
		AllowedMethods:   c.GetAllowedMethods(),
		AllowedHeaders:   c.GetAllowedHeaders(),
		ExposedHeaders:   c.GetExposedHeaders(),
		AllowCredentials: c.GetAllowCredentials(),
		MaxAge:           int(c.GetMaxAge()),
	}
}

func protoToTenantConfig(t *csarv1.TenantConfigProto) *config.TenantConfig {
	return &config.TenantConfig{
		Header:   t.GetHeader(),
		Backends: t.GetBackends(),
		Default:  t.GetDefaultBackend(),
	}
}

func protoToCacheTTLRule(p *csarv1.CacheTTLRuleProto) config.CacheTTLRule {
	if p == nil {
		return config.CacheTTLRule{}
	}
	return config.CacheTTLRule{
		When: p.GetWhen(),
		From: p.GetFrom(),
		To:   p.GetTo(),
		TTL:  durationFromProto(p.GetTtl()),
	}
}

func protoToCacheKeyQuery(p *csarv1.CacheKeyQueryConfigProto) *config.CacheKeyQueryConfig {
	if p == nil {
		return nil
	}
	return &config.CacheKeyQueryConfig{
		Include:   append([]string(nil), p.GetInclude()...),
		Exclude:   append([]string(nil), p.GetExclude()...),
		Sort:      p.GetSort(),
		DropEmpty: p.GetDropEmpty(),
	}
}

func protoToCacheResponseTTLRule(p *csarv1.CacheResponseTTLRuleProto) config.CacheResponseTTLRule {
	if p == nil {
		return config.CacheResponseTTLRule{}
	}
	return config.CacheResponseTTLRule{
		When:   p.GetWhen(),
		Header: p.GetHeader(),
		Value:  p.GetValue(),
		TTL:    durationFromProto(p.GetTtl()),
	}
}

func protoToCacheResponseTag(p *csarv1.CacheResponseTagProto) config.CacheResponseTag {
	if p == nil {
		return config.CacheResponseTag{}
	}
	return config.CacheResponseTag{
		Header: p.GetHeader(),
		Prefix: p.GetPrefix(),
	}
}

func protoToCacheBypass(p *csarv1.CacheBypassConfigProto) *config.CacheBypassConfig {
	if p == nil {
		return nil
	}
	hs := p.GetHeaders()
	out := make([]config.CacheBypassHeader, 0, len(hs))
	for _, h := range hs {
		if h == nil {
			continue
		}
		out = append(out, config.CacheBypassHeader{
			Name:                h.GetName(),
			Value:               h.GetValue(),
			RequireGatewayScope: h.GetRequireGatewayScope(),
		})
	}
	return &config.CacheBypassConfig{Headers: out}
}

func protoToCacheCoalesce(p *csarv1.CacheCoalesceConfigProto) *config.CacheCoalesceConfig {
	if p == nil {
		return nil
	}
	return &config.CacheCoalesceConfig{
		Enabled:           p.GetEnabled(),
		Wait:              durationFromProto(p.GetWait()),
		WaitTimeoutStatus: int(p.GetWaitTimeoutStatus()),
	}
}

func protoToCacheConfig(c *csarv1.CacheConfigProto) *config.CacheConfig {
	if c == nil {
		return nil
	}
	cc := &config.CacheConfig{
		Use:                  c.GetUse(),
		Store:                c.GetStore(),
		Key:                  c.GetKey(),
		FailMode:             c.GetFailMode(),
		TTL:                  durationFromProto(c.GetTtl()),
		TTLJitter:            c.GetTtlJitter(),
		MaxEntries:           int(c.GetMaxEntries()),
		MaxBodySize:          c.GetMaxBodySize(),
		MaxRequestBodySize:   c.GetMaxRequestBodySize(),
		Methods:              append([]string(nil), c.GetMethods()...),
		ContentTypes:         append([]string(nil), c.GetContentTypes()...),
		Namespaces:           append([]string(nil), c.GetNamespaces()...),
		Tags:                 append([]string(nil), c.GetTags()...),
		VaryHeaders:          append([]string(nil), c.GetVaryHeaders()...),
		CacheStatuses:        append([]string(nil), c.GetCacheStatuses()...),
		OperationTimeout:     durationFromProto(c.GetOperationTimeout()),
		StaleIfError:         durationFromProto(c.GetStaleIfError()),
		StaleWhileRevalidate: durationFromProto(c.GetStaleWhileRevalidate()),
	}
	if c.GetEnabledSet() {
		v := c.GetEnabled()
		cc.Enabled = &v
	}
	if tr := c.GetTtlRules(); len(tr) > 0 {
		cc.TTLRules = make([]config.CacheTTLRule, 0, len(tr))
		for _, r := range tr {
			cc.TTLRules = append(cc.TTLRules, protoToCacheTTLRule(r))
		}
	}
	cc.KeyQuery = protoToCacheKeyQuery(c.GetKeyQuery())
	if rtr := c.GetResponseTtlRules(); len(rtr) > 0 {
		cc.ResponseTTLRules = make([]config.CacheResponseTTLRule, 0, len(rtr))
		for _, r := range rtr {
			cc.ResponseTTLRules = append(cc.ResponseTTLRules, protoToCacheResponseTTLRule(r))
		}
	}
	if rtg := c.GetResponseTags(); len(rtg) > 0 {
		cc.ResponseTags = make([]config.CacheResponseTag, 0, len(rtg))
		for _, t := range rtg {
			cc.ResponseTags = append(cc.ResponseTags, protoToCacheResponseTag(t))
		}
	}
	cc.Bypass = protoToCacheBypass(c.GetBypass())
	cc.Coalesce = protoToCacheCoalesce(c.GetCoalesce())
	return cc
}

func protoToCachePoliciesMap(m map[string]*csarv1.CacheConfigProto) map[string]config.CacheConfig {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]config.CacheConfig, len(m))
	for name, pb := range m {
		if pb == nil {
			continue
		}
		out[name] = *protoToCacheConfig(pb)
	}
	return out
}

func protoToCacheInvalidationConfig(c *csarv1.CacheInvalidationConfigProto) *config.CacheInvalidationConfig {
	if c == nil {
		return nil
	}
	ci := &config.CacheInvalidationConfig{
		Use:            c.GetUse(),
		Store:          c.GetStore(),
		Tags:           c.GetTags(),
		BumpNamespaces: c.GetBumpNamespaces(),
		OnStatus:       c.GetOnStatus(),
	}
	if c.GetEnabledSet() {
		v := c.GetEnabled()
		ci.Enabled = &v
	}
	if op := c.GetOperationTimeout(); op != nil {
		ci.OperationTimeout = configutil.Duration{Duration: op.AsDuration()}
	}
	if deb := c.GetDebounce(); deb != nil {
		ci.Debounce = configutil.Duration{Duration: deb.AsDuration()}
	}
	return ci
}

func protoToCacheInvalidationPoliciesMap(m map[string]*csarv1.CacheInvalidationConfigProto) map[string]config.CacheInvalidationConfig {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]config.CacheInvalidationConfig, len(m))
	for name, pb := range m {
		if pb == nil {
			continue
		}
		out[name] = *protoToCacheInvalidationConfig(pb)
	}
	return out
}

func protoToAuthValidateConfig(a *csarv1.AuthValidateConfigProto) *config.AuthValidateConfig {
	result := &config.AuthValidateConfig{
		Methods:               protoToAuthMethods(a.GetMethods()),
		Use:                   a.GetUse(),
		Mode:                  a.GetMode(),
		JWKSURL:               a.GetJwksUrl(),
		JWKSTLS:               a.GetJwksTls(),
		SessionEndpoint:       a.GetSessionEndpoint(),
		SessionTLS:            a.GetSessionTls(),
		IntrospectionEndpoint: a.GetIntrospectionEndpoint(),
		IntrospectionTLS:      a.GetIntrospectionTls(),
		RequiredScope:         a.GetRequiredScope(),
		CredentialProfile:     a.GetCredentialProfile(), ResourceNamespace: a.GetResourceNamespace(),
		ResourcePathParam: a.GetResourcePathParam(),
		ForwardHeaders:    a.GetForwardHeaders(),
		Issuer:            a.GetIssuer(),
		Audiences:         a.GetAudiences(),
		HeaderName:        a.GetHeaderName(),
		TokenPrefix:       a.GetTokenPrefix(),
		CacheTTL:          configutil.Duration{Duration: a.GetCacheTtl().AsDuration()},
		RequiredClaims:    a.GetRequiredClaims(),
		ForwardClaims:     a.GetForwardClaims(),
		CookieName:        a.GetCookieName(),
		IssueTokens:       protoToIssueTokens(a.GetIssueTokens()),
	}
	if policy := a.GetAccountScopeAnyOf(); policy != nil {
		result.AccountScopeAnyOf = append([]string{}, policy.GetScopes()...)
		version := policy.GetPolicyVersion()
		result.SnapshotAccountScopeVersion = &version
	}
	return result
}

func protoToIssueTokens(tokens []*csarv1.IssueTokenConfigProto) []config.IssueTokenConfig {
	if len(tokens) == 0 {
		return nil
	}
	out := make([]config.IssueTokenConfig, 0, len(tokens))
	for _, token := range tokens {
		out = append(out, config.IssueTokenConfig{
			Profile:        token.GetProfile(),
			InjectHeader:   token.GetInjectHeader(),
			InjectFormat:   token.GetInjectFormat(),
			OnMissingClaim: token.GetOnMissingClaim(),
		})
	}
	return out
}

func protoToAccessControl(a *csarv1.AccessControlProto) *config.AccessControlConfig {
	return &config.AccessControlConfig{
		AllowCIDRs:        a.GetAllowCidrs(),
		TrustProxy:        a.GetTrustProxy(),
		TrustedProxyCIDRs: a.GetTrustedProxyCidrs(),
	}
}

func protoToProtocol(p *csarv1.ProtocolPolicyProto) *config.ProtocolPolicy {
	pp := &config.ProtocolPolicy{}
	if p.GetEmitWaitMsSet() {
		v := p.GetEmitWaitMs()
		pp.EmitWaitMS = &v
	}
	if p.GetTransparentRetrySet() {
		v := p.GetTransparentRetry()
		pp.TransparentRetry = &v
	}
	if p.GetEmitClientHintSet() {
		v := p.GetEmitClientHint()
		pp.EmitClientHint = &v
	}
	return pp
}

func protoToDebugHeaders(d *csarv1.DebugHeadersProto) *config.DebugHeadersConfig {
	dh := &config.DebugHeadersConfig{
		Enabled:         d.GetEnabled(),
		RequestIDHeader: d.GetRequestIdHeader(),
	}
	if d.GetEmitRouteIdSet() {
		v := d.GetEmitRouteId()
		dh.EmitRouteID = &v
	}
	return dh
}

// ---------------------------------------------------------------------------
// Top-level policy map converters
// ---------------------------------------------------------------------------

func protoToCircuitBreakers(cbs map[string]*csarv1.CircuitBreakerProfileProto) map[string]config.CircuitBreakerProfile {
	if len(cbs) == 0 {
		return nil
	}
	out := make(map[string]config.CircuitBreakerProfile, len(cbs))
	for name, cb := range cbs {
		out[name] = config.CircuitBreakerProfile{
			MaxRequests:      cb.GetMaxRequests(),
			Interval:         configutil.Duration{Duration: cb.GetInterval().AsDuration()},
			Timeout:          configutil.Duration{Duration: cb.GetTimeout().AsDuration()},
			FailureThreshold: cb.GetFailureThreshold(),
		}
	}
	return out
}

func protoToSecurityProfiles(profiles map[string]*csarv1.SecurityConfigProto) map[string]config.SecurityConfig {
	if len(profiles) == 0 {
		return nil
	}
	out := make(map[string]config.SecurityConfig, len(profiles))
	for name, s := range profiles {
		out[name] = protoToSecurity(s)
	}
	return out
}

func protoToThrottlingPolicies(policies map[string]*csarv1.ThrottlingPolicyProto) map[string]config.ThrottlingPolicy {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.ThrottlingPolicy, len(policies))
	for name, p := range policies {
		tp := config.ThrottlingPolicy{
			RPS:             p.GetRps(),
			Burst:           int(p.GetBurst()),
			MaxWait:         configutil.Duration{Duration: p.GetMaxWait().AsDuration()},
			Backend:         p.GetBackend(),
			Key:             p.GetKey(),
			ExcludeIPs:      p.GetExcludeIps(),
			ClientLimitMode: p.GetClientLimitMode(),
			Quotas:          protoToQuotas(p.GetQuotas()),
		}
		if vips := p.GetVipOverrides(); len(vips) > 0 {
			tp.VIPOverrides = make([]config.VIPOverride, 0, len(vips))
			for _, v := range vips {
				tp.VIPOverrides = append(tp.VIPOverrides, config.VIPOverride{
					Header: v.GetHeader(),
					Values: v.GetValues(),
				})
			}
		}
		out[name] = tp
	}
	return out
}

func protoToCORSPolicies(policies map[string]*csarv1.CORSConfigProto) map[string]config.CORSConfig {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.CORSConfig, len(policies))
	for name, c := range policies {
		out[name] = *protoToCORSConfig(c)
	}
	return out
}

func protoToRetryPolicies(policies map[string]*csarv1.RetryConfigProto) map[string]config.RetryConfig {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.RetryConfig, len(policies))
	for name, r := range policies {
		out[name] = *protoToRetryConfig(r)
	}
	return out
}

func protoToRedactPolicies(policies map[string]*csarv1.RedactConfigProto) map[string]config.RedactConfig {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.RedactConfig, len(policies))
	for name, r := range policies {
		out[name] = *protoToRedactConfig(r)
	}
	return out
}

func protoToAuthValidatePolicies(policies map[string]*csarv1.AuthValidateConfigProto) map[string]config.AuthValidateConfig {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.AuthValidateConfig, len(policies))
	for name, a := range policies {
		out[name] = *protoToAuthValidateConfig(a)
	}
	return out
}

func protoToAuthzRouteConfig(a *csarv1.AuthzRouteConfigProto) *config.AuthzRouteConfig {
	out := &config.AuthzRouteConfig{
		Use:          a.GetUse(),
		PolicyName:   a.GetPolicyName(),
		Subject:      a.GetSubject(),
		Resource:     a.GetResource(),
		Action:       a.GetAction(),
		ScopeType:    a.GetScopeType(),
		ScopeID:      a.GetScopeId(),
		StripHeaders: a.GetStripHeaders(),
	}
	if branches := a.GetAnyOf(); len(branches) > 0 {
		out.AnyOf = make([]config.AuthzRouteConfig, 0, len(branches))
		for _, b := range branches {
			out.AnyOf = append(out.AnyOf, *protoToAuthzRouteConfig(b))
		}
	}
	return out
}

func protoToAuthzPolicies(policies map[string]*csarv1.AuthzRouteConfigProto) map[string]config.AuthzRouteConfig {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.AuthzRouteConfig, len(policies))
	for name, a := range policies {
		out[name] = *protoToAuthzRouteConfig(a)
	}
	return out
}

func protoToBackendTLSPolicies(policies map[string]*csarv1.BackendTLSConfigProto) map[string]config.BackendTLSPolicy {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.BackendTLSPolicy, len(policies))
	for name, p := range policies {
		out[name] = config.BackendTLSPolicy{
			InsecureSkipVerify: p.GetInsecureSkipVerify(),
			CAFile:             p.GetCaFile(),
			CertFile:           p.GetCertFile(),
			KeyFile:            p.GetKeyFile(),
		}
	}
	return out
}

func protoToBackendPools(policies map[string]*csarv1.BackendPoolConfigProto) map[string]config.BackendPoolConfig {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.BackendPoolConfig, len(policies))
	for name, p := range policies {
		out[name] = config.BackendPoolConfig{
			MaxIdleConns:          int(p.GetMaxIdleConns()),
			MaxIdleConnsPerHost:   int(p.GetMaxIdleConnsPerHost()),
			MaxConnsPerHost:       int(p.GetMaxConnsPerHost()),
			DialTimeout:           durationFromProto(p.GetDialTimeout()),
			TLSHandshakeTimeout:   durationFromProto(p.GetTlsHandshakeTimeout()),
			ResponseHeaderTimeout: durationFromProto(p.GetResponseHeaderTimeout()),
			IdleConnTimeout:       durationFromProto(p.GetIdleConnTimeout()),
			ExpectContinueTimeout: durationFromProto(p.GetExpectContinueTimeout()),
		}
	}
	return out
}

func durationFromProto(d *durationpb.Duration) configutil.Duration {
	if d == nil {
		return configutil.Duration{}
	}
	return configutil.Duration{Duration: d.AsDuration()}
}

func protoToAuditCaptureConfig(ac *csarv1.AuditCaptureConfigProto) *config.AuditCaptureConfig {
	if ac == nil {
		return nil
	}
	cfg := &config.AuditCaptureConfig{
		Response:         ac.GetResponse(),
		ResponseMaxBytes: ac.GetResponseMaxBytes(),
		Use:              ac.GetUse(),
		MaxBytes:         ac.GetMaxBytes(),
		Redact:           ac.GetRedact(),
		Fields:           ac.GetFields(),
		SensitiveFields:  ac.GetSensitiveFields(),
		Mask:             ac.GetMask(),
	}
	if ac.GetRequestSet() {
		v := ac.GetRequest()
		cfg.Request = &v
	}
	if ac.GetIncludeQuerySet() {
		v := ac.GetIncludeQuery()
		cfg.IncludeQuery = &v
	}
	return cfg
}

func protoToAuditCapturePolicies(policies map[string]*csarv1.AuditCaptureConfigProto) map[string]config.AuditCaptureConfig {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]config.AuditCaptureConfig, len(policies))
	for name, ac := range policies {
		out[name] = *protoToAuditCaptureConfig(ac)
	}
	return out
}

func protoToAuthMethods(methods []*csarv1.AuthValidateConfigProto) []config.AuthValidateConfig {
	if methods == nil {
		return nil
	}
	out := make([]config.AuthValidateConfig, 0, len(methods))
	for _, method := range methods {
		out = append(out, *protoToAuthValidateConfig(method))
	}
	return out
}

func protoToQuotas(quotas []*throttlev1.RequestQuota) []config.RequestQuota {
	if quotas == nil {
		return nil
	}
	out := make([]config.RequestQuota, 0, len(quotas))
	for _, q := range quotas {
		out = append(out, config.RequestQuota{Name: q.GetName(), Key: q.GetKey(), Requests: int(q.GetRequests()), Window: configutil.Duration{Duration: q.GetWindow().AsDuration()}})
	}
	return out
}
