package router

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/ledatu/csar-core/tlsx"

	"github.com/ledatu/csar/internal/authn"
	"github.com/ledatu/csar/internal/backpressure"
	"github.com/ledatu/csar/internal/cache"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/dlp"
	"github.com/ledatu/csar/internal/loadbalancer"
	"github.com/ledatu/csar/internal/proxy"
	"github.com/ledatu/csar/internal/resilience"
	"github.com/ledatu/csar/internal/retry"
	"github.com/ledatu/csar/internal/routepattern"
	"github.com/ledatu/csar/internal/tenant"
	"github.com/ledatu/csar/internal/throttle"
)

// New creates a new Router from the given configuration.
func New(cfg *config.Config, logger *slog.Logger, opts ...Option) (*Router, error) {
	if err := cfg.ValidateResponseCompression(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateRequestQuotas(); err != nil {
		return nil, err
	}
	r := &Router{
		routes: make(map[string]*route),
		cfg:    cfg,
		logger: logger,
	}

	for _, opt := range opts {
		opt(r)
	}
	sharedTM := r.throttleManager
	r.throttleManager = throttle.NewManager()
	built := false
	defer func() {
		if !built {
			r.Close()
		}
	}()
	flatRoutes := cfg.FlatRoutes()
	if err := r.validateOriginSelections(flatRoutes); err != nil {
		return nil, err
	}
	if err := r.setupUsage(cfg); err != nil {
		return nil, err
	}
	if cfg.RequiredCapabilities()[config.RequestQuotaCapability] != 0 {
		if r.redisClient == nil {
			return nil, fmt.Errorf("request quotas require Redis")
		}
		r.quotaRedis = r.newAdmissionRedis()
	}
	selections, selectionErr := credentialRejectionSelections(r.credentialRejectionRoutes, flatRoutes)
	if selectionErr != nil {
		return nil, selectionErr
	}
	if len(selections) > 0 && (r.authInjector == nil || !r.authInjector.SupportsCredentialRejection()) {
		return nil, fmt.Errorf("credential rejection routes require a rejection-capable auth injector")
	}
	r.credentialRejectionKeys = selections
	r.transportRegistry = newTransportRegistry(cfg.BackendPools, r.ssrfProtection)

	// Resolve the request ID header name once at construction time.
	r.reqIDHeader = "X-Request-ID"
	if cfg.DebugHeaders != nil && cfg.DebugHeaders.RequestIDHeader != "" {
		r.reqIDHeader = cfg.DebugHeaders.RequestIDHeader
	}

	// Set up global throttle if configured.
	if cfg.GlobalThrottle != nil {
		r.globalThrottle = throttle.New(
			cfg.GlobalThrottle.RPS,
			cfg.GlobalThrottle.Burst,
			cfg.GlobalThrottle.MaxWait.Duration,
		)
		logger.Info("global throttle configured",
			"rps", cfg.GlobalThrottle.RPS,
			"burst", cfg.GlobalThrottle.Burst,
			"max_wait", cfg.GlobalThrottle.MaxWait.Duration,
		)
	}

	// Parse global access control and trusted proxy CIDRs. Trusting proxy
	// headers is independent from applying a global IP allowlist.
	if cfg.AccessControl != nil {
		r.globalTrustProxy = cfg.AccessControl.TrustProxy
		if len(cfg.AccessControl.AllowCIDRs) > 0 {
			nets, err := parseCIDRList(cfg.AccessControl.AllowCIDRs)
			if err != nil {
				return nil, fmt.Errorf("global access_control: %w", err)
			}
			r.globalCIDRs = nets
			r.hasGlobalACL = true
		}
		if len(cfg.AccessControl.TrustedProxyCIDRs) > 0 {
			nets, err := parseCIDRList(cfg.AccessControl.TrustedProxyCIDRs)
			if err != nil {
				return nil, fmt.Errorf("global access_control.trusted_proxy_cidrs: %w", err)
			}
			r.globalTrustedProxies = nets
		}
		logger.Info("global access control configured",
			"cidrs", cfg.AccessControl.AllowCIDRs,
			"trust_proxy", r.globalTrustProxy,
			"trusted_proxy_cidrs", cfg.AccessControl.TrustedProxyCIDRs,
		)
	}

	// Build circuit breaker manager from config
	cbManager := resilience.NewCircuitBreakerManager()
	for name, cbCfg := range cfg.CircuitBreakers {
		cbManager.Register(name, resilience.CircuitBreakerConfig{
			MaxRequests:      cbCfg.MaxRequests,
			Interval:         cbCfg.Interval.Duration,
			Timeout:          cbCfg.Timeout.Duration,
			FailureThreshold: cbCfg.FailureThreshold,
		})
		logger.Info("registered circuit breaker", "name", name)
	}

	for i := range flatRoutes {
		fr := &flatRoutes[i]
		if err := r.buildRoute(cfg, *fr, cbManager, logger); err != nil {
			return nil, err
		}
	}
	sort.Slice(r.regexRoutes, func(i, j int) bool {
		return r.regexRoutes[i].specificity.MorePreciseThan(r.regexRoutes[j].specificity)
	})
	if sharedTM != nil {
		sharedTM.ReplaceFrom(r.throttleManager)
		r.throttleManager = sharedTM
	}
	built = true

	return r, nil
}

// buildRoute creates and registers a single route from a FlatRoute definition.
func (r *Router) buildRoute(cfg *config.Config, fr config.FlatRoute, cbManager *resilience.CircuitBreakerManager, logger *slog.Logger) error {
	if err := fr.Route.AuthValidate.ValidateDelegationV2(fr.Path); err != nil {
		return err
	}
	if fr.Route.AuthValidate != nil && fr.Route.AuthValidate.RequiresDelegationV2() {
		if err := cfg.ValidateRouteDelegationV2(fr.Route.AuthValidate, fr.Path, fr.Route.Authz != nil); err != nil {
			return err
		}
	}
	if fr.Route.AuthValidate != nil && fr.Route.AuthValidate.ForwardsDelegationV2() {
		backend := fr.Route.Backend
		if backend.TLS == nil || backend.TLS.InsecureSkipVerify || backend.TLS.CertFile == "" || backend.TLS.KeyFile == "" {
			return fmt.Errorf("v2 exchange requires verified backend mTLS")
		}
		for _, target := range backend.AllTargets() {
			if !strings.HasPrefix(target, "https://") {
				return fmt.Errorf("v2 exchange requires HTTPS backend")
			}
		}
	}
	if err := fr.Route.ValidateGrantCache(); err != nil {
		return fmt.Errorf("route %s %s: %w", fr.Method, fr.Path, err)
	}
	// Build proxy options (TLS, SSRF protection, etc.)
	var proxyOpts []proxy.Option
	backendTransport, transportKey, err := r.transportRegistry.forBackend(fr.Route.Backend)
	if err != nil {
		return fmt.Errorf("building outbound transport for %s %s: %w", fr.Method, fr.Path, err)
	}
	proxyOpts = append(proxyOpts, proxy.WithTransport(backendTransport))
	// Apply path_mode: "append" preserves old join behaviour; "replace" (default)
	// makes the target_url path the exact upstream path.
	if fr.Route.Backend.IsAppendPathMode() {
		proxyOpts = append(proxyOpts, proxy.WithPathMode("append"))
	}

	rp, err := proxy.New(fr.Route.Backend.TargetURL, proxyOpts...)
	if err != nil {
		return fmt.Errorf("creating proxy for %s %s: %w", fr.Method, fr.Path, err)
	}

	key := throttle.RouteKey(strings.ToUpper(fr.Method), fr.Path)

	rt := &route{
		config:          fr.Route,
		proxy:           rp,
		routeKey:        key,
		method:          strings.ToUpper(fr.Method),
		originalPath:    fr.Path,
		upstreamTimeout: fr.Route.Backend.Timeout.Duration,
	}
	rt.responseWrapper = r.responseCompression(fr.Route.ResponseCompression)

	rt.rejectionHeader, rt.rejectCredentialUnauthorized = r.credentialRejectionKeys[key]

	// Set up load balancing if multiple targets are configured (audit §3.2 Criticism 3).
	allTargets := fr.Route.Backend.AllTargets()
	if len(allTargets) > 1 {
		if err := r.setupLoadBalancer(rt, fr, allTargets, key, logger, backendTransport); err != nil {
			return err
		}
	}

	// Compile regex path pattern if path contains {var:regex} segments.
	if pat, varNames, hasRegex := routepattern.Compile(fr.Path); hasRegex {
		rt.pathPattern = pat
		rt.pathVarNames = varNames
		rt.specificity = routepattern.SpecificityOf(fr.Path)
		if fr.Route.Backend.PathRewrite != "" {
			rt.pathRewrite = fr.Route.Backend.PathRewrite
		}
		logger.Info("registered regex route",
			"method", rt.method,
			"path", fr.Path,
			"pattern", pat.String(),
		)
	}

	// Track which headers to strip for security injection.
	if err := r.setupSecurity(rt, fr, key, logger); err != nil {
		return err
	}

	// Parse per-route access control CIDRs.
	if err := r.setupAccess(rt, fr, key, logger); err != nil {
		return err
	}

	// Set up throttler if traffic config is present
	if err := r.setupThrottle(rt, cfg, fr, key, logger); err != nil {
		return err
	}

	// Set up circuit breaker if resilience config is present
	if fr.Route.Resilience != nil && fr.Route.Resilience.CircuitBreaker != "" {
		cb := cbManager.Get(fr.Route.Resilience.CircuitBreaker)
		if cb != nil {
			rt.circuitBreaker = cb
			logger.Info("route uses circuit breaker",
				"route", key,
				"breaker", fr.Route.Resilience.CircuitBreaker,
			)
		}
	}

	// Set up backpressure middleware if adaptive_backpressure or auto_retry_429 is enabled.
	// Must come before retry so that retry wraps backpressure in the handler chain:
	//   retry → backpressure → proxy
	r.setupBackpressure(rt, fr, key, logger)

	// Install retry capture only for an explicit retry budget.
	if fr.Route.OrdinaryRetryEnabled() {
		r.setupRetry(rt, fr, key, logger)
	}

	// Set up auth validation if auth-validate config is present (audit §3.3.1).
	if fr.Route.AuthValidate != nil {
		if err := r.setupAuthentication(rt, fr, cfg, key, logger); err != nil {
			return err
		}
	}

	// Set up DLP redaction if redact config is present (audit §3.3.2).
	if fr.Route.Redact != nil && fr.Route.Redact.IsEnabled() {
		r.setupDLP(rt, fr, key, logger)
	}

	// Set up multi-tenant routing if tenant config is present (audit §3.3.3).
	if fr.Route.Tenant != nil {
		r.setupTenant(rt, fr, key, logger, backendTransport, transportKey)
	}

	// Set up CORS config if present (audit §3.2 Criticism 5).
	if fr.Route.CORS != nil {
		rt.corsConfig = fr.Route.CORS
		logger.Info("CORS enabled",
			"route", key,
			"origins", fr.Route.CORS.AllowedOrigins,
		)
	}

	// Set up response caching if cache config is present (audit §3.2 Criticism 4).
	if fr.Route.Cache != nil && fr.Route.Cache.IsEnabled() {
		r.setupCache(rt, fr, key, logger)
	}

	if fr.Route.CacheInvalidate != nil && fr.Route.CacheInvalidate.IsEnabled() {
		r.setupCacheInvalidation(rt, fr, key, logger)
	}

	// Set up authz authorization if authz config is present.
	if fr.Route.Authz != nil {
		if r.authzClient == nil {
			return fmt.Errorf("route %s has x-csar-authz config but no AuthzClient is configured — "+
				"provide WithAuthzClient() or remove the authz config", key)
		}
		rt.authzConfig = fr.Route.Authz
		branches := fr.Route.Authz.Branches()
		branchSummary := make([]string, 0, len(branches))
		for i := range branches {
			b := &branches[i]
			branchSummary = append(branchSummary, fmt.Sprintf("%s=%s:%s@%s", b.PolicyName, b.Resource, b.Action, b.ScopeType))
		}
		logger.Info("authz authorization enabled",
			"route", key,
			"policy", fr.Route.Authz.PolicyName,
			"branches", branchSummary,
			"strip_headers", fr.Route.Authz.StripHeaders,
		)
	}

	// Access audit (csar-audit): explicit x-csar-audit or default by HTTP method.
	if fr.Route.Audit != nil {
		rt.auditMode = *fr.Route.Audit
		if rt.auditMode.RequiresAuditClient() && r.auditClient == nil {
			return fmt.Errorf("route %s has x-csar-audit: %q but no audit client is configured — "+
				"provide WithAuditClient() or set audit.address in config", key, rt.auditMode)
		}
	} else {
		if defaultAuditForMutatingMethod(fr.Method) {
			rt.auditMode = config.AuditModeAll
		} else {
			rt.auditMode = config.AuditModeOff
		}
		if rt.auditMode.RequiresAuditClient() && r.auditClient == nil {
			rt.auditMode = config.AuditModeOff
		}
	}

	if fr.Route.AuditCapture != nil {
		capture := fr.Route.AuditCapture
		if capture.CaptureRequestEnabled() || capture.CaptureResponseEnabled() {
			if r.auditClient == nil {
				return fmt.Errorf("route %s has x-csar-audit-capture with diagnostics capture but no audit client is configured",
					key)
			}
			if !rt.auditMode.IsActive() {
				return fmt.Errorf("route %s has x-csar-audit-capture with diagnostics capture but x-csar-audit is off",
					key)
			}
		}
		rt.auditCapture = capture
	}
	if fr.Route.AuditRelease {
		if _, ok := r.auditClient.(receiptRecorder); !ok || rt.auditMode != config.AuditModeAll || rt.authentication == nil || rt.authzConfig == nil {
			return fmt.Errorf("route %s: audit release requires authenticated authorization, audit all and synchronous receipt client", key)
		}
	}

	if rt.auditMode.IsActive() && fr.Route.Audit != nil {
		logger.Info("route audit enabled (explicit x-csar-audit)", "route", key, "mode", rt.auditMode)
	}

	// Apply max_response_size to DLP config if set (audit §2.3.4).
	if fr.Route.MaxResponseSize > 0 && rt.dlpConfig != nil {
		rt.dlpConfig.MaxResponseSize = fr.Route.MaxResponseSize
		logger.Info("max_response_size applied to DLP",
			"route", key,
			"max_bytes", fr.Route.MaxResponseSize,
		)
	}

	if err := r.checkOriginRoute(rt, backendTransport); err != nil {
		return err
	}
	if rt.pathPattern != nil {
		r.regexRoutes = append(r.regexRoutes, rt)
	} else {
		r.routes[key] = rt
	}

	return nil
}

// setupLoadBalancer configures load balancing for a route with multiple targets.
func (r *Router) setupLoadBalancer(rt *route, fr config.FlatRoute, allTargets []string, key string, logger *slog.Logger, transport http.RoundTripper) error {
	strategy := loadbalancer.RoundRobin
	if fr.Route.Backend.LoadBalancer == "random" {
		strategy = loadbalancer.Random
	}
	var lbOpts []loadbalancer.PoolOption
	if transport != nil {
		lbOpts = append(lbOpts, loadbalancer.WithTransport(transport))
	}
	if fr.Route.Backend.IsAppendPathMode() {
		lbOpts = append(lbOpts, loadbalancer.WithPathMode("append"))
	}
	lb, err := loadbalancer.New(allTargets, strategy, logger, lbOpts...)
	if err != nil {
		return fmt.Errorf("creating load balancer for %s %s: %w", fr.Method, fr.Path, err)
	}

	// Start active health checks if configured.
	if hc := fr.Route.Backend.HealthCheck; hc != nil && hc.Enabled {
		lb.StartHealthChecks(context.Background(), loadbalancer.HealthCheckConfig{
			Enabled:            true,
			Mode:               hc.Mode,
			Path:               hc.Path,
			Interval:           hc.Interval.Duration,
			Timeout:            hc.Timeout.Duration,
			UnhealthyThreshold: hc.UnhealthyThreshold,
			HealthyThreshold:   hc.HealthyThreshold,
		})
		logger.Info("active health checks started for route",
			"route", key,
			"mode", hc.Mode,
			"interval", hc.Interval.Duration,
		)
	}

	rt.loadBalancer = lb
	r.pools = append(r.pools, lb)
	logger.Info("load balancer enabled",
		"route", key,
		"strategy", string(strategy),
		"targets", len(allTargets),
	)
	return nil
}

// setupSecurity configures security header injection for a route.
func (r *Router) setupSecurity(rt *route, fr config.FlatRoute, key string, logger *slog.Logger) error {
	if len(fr.Route.Security) == 0 {
		return nil
	}

	// Fail closed: if a route declares security config but no AuthInjector
	// is provided, refuse to start — never silently proxy without credentials.
	if r.authInjector == nil {
		return fmt.Errorf("route %s has x-csar-security config but no AuthInjector is configured — "+
			"provide WithAuthInjector() or remove the security config", key)
	}
	for _, sec := range fr.Route.Security {
		if sec.InjectHeader != "" {
			rt.injectHeaders = append(rt.injectHeaders, sec.InjectHeader)
		}
	}
	logger.Info("route has security injection configured",
		"route", key,
		"credentials", len(fr.Route.Security),
		"inject_headers", rt.injectHeaders,
	)
	return nil
}

// setupAccess configures IP access control for a route.
func (r *Router) setupAccess(rt *route, fr config.FlatRoute, key string, logger *slog.Logger) error {
	if fr.Route.Access != nil {
		if len(fr.Route.Access.AllowCIDRs) > 0 {
			nets, err := parseCIDRList(fr.Route.Access.AllowCIDRs)
			if err != nil {
				return fmt.Errorf("route %s x-csar-access: %w", key, err)
			}
			rt.allowCIDRs = nets
			rt.hasRouteACL = true
		}
		if len(fr.Route.Access.TrustedProxyCIDRs) > 0 {
			nets, err := parseCIDRList(fr.Route.Access.TrustedProxyCIDRs)
			if err != nil {
				return fmt.Errorf("route %s x-csar-access.trusted_proxy_cidrs: %w", key, err)
			}
			rt.trustedProxyCIDRs = nets
		} else {
			rt.trustedProxyCIDRs = r.globalTrustedProxies
		}
		rt.trustProxy = fr.Route.Access.TrustProxy
		logger.Info("route access control configured",
			"route", key,
			"cidrs", fr.Route.Access.AllowCIDRs,
			"trust_proxy", rt.trustProxy,
			"trusted_proxy_cidrs", fr.Route.Access.TrustedProxyCIDRs,
		)
	} else {
		// No per-route access control — inherit global trust_proxy settings.
		rt.trustProxy = r.globalTrustProxy
		rt.trustedProxyCIDRs = r.globalTrustedProxies
	}
	return nil
}

// setupThrottle configures throttling for a route.
func (r *Router) setupThrottle(rt *route, cfg *config.Config, fr config.FlatRoute, key string, logger *slog.Logger) error {
	if fr.Route.Traffic == nil {
		logger.Info("registered route (no throttle)",
			"method", strings.ToUpper(fr.Method),
			"path", fr.Path,
		)
		return nil
	}

	t := fr.Route.Traffic
	backend := t.Backend
	if backend == "" {
		backend = "local"
	}

	switch {
	case t.Key != "" && backend == "redis":
		// Dynamic key → per-entity Redis GCRA
		if r.redisClient == nil {
			return fmt.Errorf("route %s has dynamic key but no Redis client configured", key)
		}
		keyPrefix := "csar:rl:"
		if cfg.Redis != nil && cfg.Redis.KeyPrefix != "" {
			keyPrefix = cfg.Redis.KeyPrefix
		}
		dt := throttle.NewDynamicThrottler(r.redisClient, keyPrefix, t.Key, t.RPS, t.Burst, t.MaxWait.Duration)
		quotas := make([]throttle.RequestQuota, len(t.Quotas))
		for i, q := range t.Quotas {
			quotas[i] = throttle.RequestQuota{Name: q.Name, Key: q.Key, Requests: q.Requests, Window: q.Window.Duration}
		}
		if err := dt.SetQuotas(r.quotaRedis, quotas); err != nil {
			return err
		}
		r.throttleManager.RegisterWaiter(key, dt)
		logger.Info("registered dynamic-key throttle",
			"route", key,
			"key_template", t.Key,
			"rps", t.RPS,
			"burst", t.Burst,
		)

	case backend == "redis":
		// Static Redis GCRA
		if r.redisClient == nil {
			return fmt.Errorf("route %s has redis backend but no Redis client configured", key)
		}
		keyPrefix := "csar:rl:"
		if cfg.Redis != nil && cfg.Redis.KeyPrefix != "" {
			keyPrefix = cfg.Redis.KeyPrefix
		}
		rth := throttle.NewRedisThrottler(r.redisClient, keyPrefix, key, t.RPS, t.Burst, t.MaxWait.Duration)
		r.throttleManager.RegisterWaiter(key, rth)
		logger.Info("registered redis GCRA throttle",
			"route", key,
			"rps", t.RPS,
			"burst", t.Burst,
		)

	default:
		// Local token bucket (or coordinator-managed local)
		r.throttleManager.Register(key, t.RPS, t.Burst, t.MaxWait.Duration)
		logger.Info("registered local throttle",
			"route", key,
			"backend", backend,
			"rps", t.RPS,
			"burst", t.Burst,
			"max_wait", t.MaxWait.Duration,
		)
	}

	rt.throttler = r.throttleManager.Get(key)

	// Parse exclude_ips for this route's throttle.
	if len(t.ExcludeIPs) > 0 {
		nets, err := parseCIDRList(t.ExcludeIPs)
		if err != nil {
			return fmt.Errorf("route %s x-csar-traffic.exclude_ips: %w", key, err)
		}
		rt.excludeIPs = nets
		logger.Info("throttle IP exclusions configured",
			"route", key,
			"exclude_ips", t.ExcludeIPs,
		)
	}

	// Build VIP overrides for this route's throttle.
	if len(t.VIPOverrides) > 0 {
		for _, vip := range t.VIPOverrides {
			vo := vipOverride{
				header: vip.Header,
				values: make(map[string]throttle.Waiter, len(vip.Values)),
			}
			for val, policyName := range vip.Values {
				policy := cfg.ThrottlingPolicies[policyName]
				vipKey := key + ":vip:" + val
				pBackend := policy.Backend
				if pBackend == "" {
					pBackend = "local"
				}
				switch {
				case policy.Key != "" && pBackend == "redis" && r.redisClient != nil:
					keyPrefix := "csar:rl:"
					if cfg.Redis != nil && cfg.Redis.KeyPrefix != "" {
						keyPrefix = cfg.Redis.KeyPrefix
					}
					dt := throttle.NewDynamicThrottler(r.redisClient, keyPrefix, policy.Key, policy.RPS, policy.Burst, policy.MaxWait.Duration)
					r.throttleManager.RegisterWaiter(vipKey, dt)
				case pBackend == "redis" && r.redisClient != nil:
					keyPrefix := "csar:rl:"
					if cfg.Redis != nil && cfg.Redis.KeyPrefix != "" {
						keyPrefix = cfg.Redis.KeyPrefix
					}
					rth := throttle.NewRedisThrottler(r.redisClient, keyPrefix, vipKey, policy.RPS, policy.Burst, policy.MaxWait.Duration)
					r.throttleManager.RegisterWaiter(vipKey, rth)
				default:
					r.throttleManager.Register(vipKey, policy.RPS, policy.Burst, policy.MaxWait.Duration)
				}
				vo.values[val] = r.throttleManager.Get(vipKey)
			}
			rt.vipOverrides = append(rt.vipOverrides, vo)
		}
		logger.Info("VIP throttle overrides configured",
			"route", key,
			"overrides", len(t.VIPOverrides),
		)
	}

	return nil
}

// setupRetry configures retry middleware for a route.
// If backpressure middleware was already set up, retry wraps it instead of
// the raw proxy — forming the chain: retry → backpressure → proxy.
func (r *Router) setupRetry(rt *route, fr config.FlatRoute, key string, logger *slog.Logger) {
	// Determine the base handler for retry to wrap.
	var baseHandler http.Handler = rt.proxy
	if rt.loadBalancer != nil {
		baseHandler = rt.loadBalancer
	}
	if rt.backpressureHandler != nil {
		baseHandler = rt.backpressureHandler
	}

	retryCfg := retry.Config{
		MaxAttempts: fr.Route.Retry.MaxAttempts,
		Backoff:     fr.Route.Retry.Backoff.Duration,
		MaxBackoff:  fr.Route.Retry.MaxBackoff.Duration,
	}
	if len(fr.Route.Retry.RetryableStatusCodes) > 0 {
		retryCfg.RetryableStatusCodes = make(map[int]struct{}, len(fr.Route.Retry.RetryableStatusCodes))
		for _, code := range fr.Route.Retry.RetryableStatusCodes {
			retryCfg.RetryableStatusCodes[code] = struct{}{}
		}
	}
	if len(fr.Route.Retry.RetryableMethods) > 0 {
		retryCfg.RetryableMethods = make(map[string]struct{}, len(fr.Route.Retry.RetryableMethods))
		for _, m := range fr.Route.Retry.RetryableMethods {
			retryCfg.RetryableMethods[strings.ToUpper(m)] = struct{}{}
		}
	}
	rt.retryHandler = retry.New(baseHandler, retryCfg, logger)
	logger.Info("retry middleware enabled",
		"route", key,
		"max_attempts", retryCfg.MaxAttempts,
		"backoff", retryCfg.Backoff,
	)
}

// setupBackpressure configures the upstream backpressure middleware for a route.
// Enabled when either adaptive_backpressure (traffic config) or auto_retry_429
// (retry config) is set. Wraps the base proxy handler.
func (r *Router) setupBackpressure(rt *route, fr config.FlatRoute, key string, logger *slog.Logger) {
	hasAdaptive := fr.Route.Traffic != nil &&
		fr.Route.Traffic.AdaptiveBackpressure != nil &&
		fr.Route.Traffic.AdaptiveBackpressure.Enabled
	hasAutoRetry := fr.Route.TransparentRetryEnabled()

	if !hasAdaptive && !hasAutoRetry {
		return
	}

	bpCfg := backpressure.Config{
		Enabled: true,
	}

	if hasAdaptive {
		abp := fr.Route.Traffic.AdaptiveBackpressure
		bpCfg.RespectHeaders = abp.RespectHeaders
		bpCfg.SuspendBucket = abp.SuspendBucket
		if abp.MaxBodyBuffer > 0 {
			bpCfg.MaxBodyBuffer = abp.MaxBodyBuffer
		}
	}

	if hasAutoRetry {
		bpCfg.AutoRetry = true
		if fr.Route.Retry != nil {
			bpCfg.MaxInternalWait = fr.Route.Retry.MaxInternalWait.Duration
		}
		if bpCfg.MaxInternalWait == 0 {
			bpCfg.MaxInternalWait = 30 * time.Second
		}
	}

	// Determine the base handler to wrap.
	var baseHandler http.Handler = rt.proxy
	if rt.loadBalancer != nil {
		baseHandler = rt.loadBalancer
	}

	rt.backpressureHandler = backpressure.New(baseHandler, bpCfg, rt.throttler, logger)
	logger.Info("backpressure middleware enabled",
		"route", key,
		"adaptive", hasAdaptive,
		"auto_retry_429", hasAutoRetry,
		"suspend_bucket", bpCfg.SuspendBucket,
		"max_internal_wait", bpCfg.MaxInternalWait,
	)
}

// setupJWT configures JWT validation for a route.
func (r *Router) setupJWT(rt *route, fr config.FlatRoute, cfg *config.Config, key string, logger *slog.Logger) error {
	tlsRef := fr.Route.AuthValidate.JWKSTLS

	if r.jwtValidators == nil {
		r.jwtValidators = make(map[string]*authn.JWTValidator)
	}

	jv, exists := r.jwtValidators[tlsRef]
	if !exists {
		var client *http.Client
		if tlsRef != "" {
			policy, ok := cfg.BackendTLSPolicies[tlsRef]
			if !ok {
				return fmt.Errorf("route %s: jwks_tls policy %q not found in backend_tls_policies", key, tlsRef)
			}
			transport, err := buildSessionTransport(&policy)
			if err != nil {
				return fmt.Errorf("route %s: failed to build JWKS TLS transport for policy %q: %w", key, tlsRef, err)
			}
			client = &http.Client{Transport: transport, Timeout: 10 * time.Second}
		}
		jv = authn.NewJWTValidator(logger, client)
		r.jwtValidators[tlsRef] = jv
	}

	rt.jwtValidator = jv
	rt.jwtConfig = &authn.Config{
		OriginReceiver: r.originReceivers[key],
		JWKSURL:        fr.Route.AuthValidate.JWKSURL,
		Issuer:         fr.Route.AuthValidate.Issuer,
		Audiences:      fr.Route.AuthValidate.Audiences,
		HeaderName:     fr.Route.AuthValidate.HeaderName,
		TokenPrefix:    fr.Route.AuthValidate.TokenPrefix,
		CacheTTL:       fr.Route.AuthValidate.CacheTTL.Duration,
		RequiredClaims: fr.Route.AuthValidate.RequiredClaims,
		ForwardClaims:  fr.Route.AuthValidate.ForwardClaims,
		CookieName:     fr.Route.AuthValidate.CookieName,
	}
	logger.Info("JWT validation enabled",
		"route", key,
		"jwks_url", fr.Route.AuthValidate.JWKSURL,
		"tls_policy", tlsRef,
	)
	return nil
}

// setupSession configures session-based auth validation for a route.
func (r *Router) setupSession(rt *route, fr config.FlatRoute, cfg *config.Config, key string, logger *slog.Logger) error {
	tlsRef := fr.Route.AuthValidate.SessionTLS

	if r.sessionValidators == nil {
		r.sessionValidators = make(map[string]*authn.SessionValidator)
	}

	sv, exists := r.sessionValidators[tlsRef]
	if !exists {
		var client *http.Client
		if tlsRef != "" {
			policy, ok := cfg.BackendTLSPolicies[tlsRef]
			if !ok {
				return fmt.Errorf("route %s: session_tls policy %q not found in backend_tls_policies", key, tlsRef)
			}
			transport, err := buildSessionTransport(&policy)
			if err != nil {
				return fmt.Errorf("route %s: failed to build session TLS transport for policy %q: %w", key, tlsRef, err)
			}
			client = &http.Client{Transport: transport, Timeout: 10 * time.Second}
		}
		sv = authn.NewSessionValidator(logger, client)
		r.sessionValidators[tlsRef] = sv
	}

	rt.sessionValidator = sv
	issueTokens := make([]authn.IssueTokenConfig, 0, len(fr.Route.AuthValidate.IssueTokens))
	for _, token := range fr.Route.AuthValidate.IssueTokens {
		issueTokens = append(issueTokens, authn.IssueTokenConfig{
			Profile:        token.Profile,
			InjectHeader:   token.InjectHeader,
			InjectFormat:   token.InjectFormat,
			OnMissingClaim: token.OnMissingClaim,
		})
	}
	rt.sessionConfig = &authn.SessionConfig{
		FreshValidation: fr.Route.AuditRelease,
		Endpoint:        fr.Route.AuthValidate.SessionEndpoint,
		CookieName:      fr.Route.AuthValidate.CookieName,
		ForwardHeaders:  fr.Route.AuthValidate.ForwardHeaders,
		CacheTTL:        fr.Route.AuthValidate.CacheTTL.Duration,
		IssueTokens:     issueTokens,
	}
	logger.Info("session validation enabled",
		"route", key,
		"endpoint", fr.Route.AuthValidate.SessionEndpoint,
		"tls_policy", tlsRef,
		"issue_tokens", len(issueTokens),
	)
	return nil
}

// setupToken configures opaque seller API key introspection over mTLS.
func (r *Router) setupToken(rt *route, fr config.FlatRoute, cfg *config.Config, key string, logger *slog.Logger) error {
	tlsRef := fr.Route.AuthValidate.IntrospectionTLS
	if r.tokenValidators == nil {
		r.tokenValidators = make(map[string]*authn.TokenValidator)
	}
	validator, ok := r.tokenValidators[tlsRef]
	if !ok {
		policy := cfg.BackendTLSPolicies[tlsRef]
		transport, err := buildSessionTransport(&policy)
		if err != nil {
			return fmt.Errorf("route %s: build introspection mTLS transport: %w", key, err)
		}
		validator = authn.NewTokenValidator(logger, &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }})
		r.tokenValidators[tlsRef] = validator
	}
	rt.tokenValidator = validator
	rt.tokenConfig = &authn.TokenConfig{
		ImportedPrefix:    fr.Route.AuthValidate.TokenPrefix,
		FreshValidation:   r.originReceivers[key] != "",
		Mode:              fr.Route.AuthValidate.Mode,
		Endpoint:          fr.Route.AuthValidate.IntrospectionEndpoint,
		RequiredScope:     fr.Route.AuthValidate.RequiredScope,
		AccountScopeAnyOf: append([]string(nil), fr.Route.AuthValidate.AccountScopeAnyOf...),
		CredentialProfile: fr.Route.AuthValidate.CredentialProfile, ResourceNamespace: fr.Route.AuthValidate.ResourceNamespace,
		SellerPathParam:   fr.Route.AuthValidate.SellerPathParam,
		ResourcePathParam: fr.Route.AuthValidate.ResourcePathParam,
		PlatformResource:  fr.Route.Authz != nil && fr.Route.Authz.ScopeType == "platform" && len(fr.Route.Authz.AnyOf) == 0,
		Audiences:         fr.Route.AuthValidate.Audiences,
		CacheTTL:          fr.Route.AuthValidate.CacheTTL.Duration,
	}
	return nil
}

// setupDLP configures DLP redaction for a route.
func (r *Router) setupDLP(rt *route, fr config.FlatRoute, key string, logger *slog.Logger) {
	if r.dlpRedactor == nil {
		r.dlpRedactor = dlp.NewRedactor(logger)
	}
	mask := fr.Route.Redact.Mask
	if mask == "" {
		mask = "***REDACTED***"
	}
	rt.dlpConfig = &dlp.Config{
		Fields: fr.Route.Redact.Fields,
		Mask:   mask,
	}
	logger.Info("DLP redaction enabled",
		"route", key,
		"fields", fr.Route.Redact.Fields,
	)
}

// setupTenant configures multi-tenant routing for a route.
func (r *Router) setupTenant(rt *route, fr config.FlatRoute, key string, logger *slog.Logger, transport http.RoundTripper, transportKey string) {
	if r.tenantRouter == nil {
		r.tenantRouter = tenant.NewRouter(logger)
	}
	rt.tenantConfig = &tenant.Config{
		Header:       fr.Route.Tenant.Header,
		Backends:     fr.Route.Tenant.Backends,
		Default:      fr.Route.Tenant.Default,
		Transport:    transport,
		TransportKey: transportKey,
	}
	logger.Info("multi-tenant routing enabled",
		"route", key,
		"header", fr.Route.Tenant.Header,
		"tenants", len(fr.Route.Tenant.Backends),
	)
}

// setupCache configures response caching for a route.
func (r *Router) setupCache(rt *route, fr config.FlatRoute, key string, logger *slog.Logger) {
	r.ensureResponseCache(logger)
	cacheCfg := &cache.Config{
		RouteKey:             key,
		Store:                fr.Route.Cache.Store,
		KeyTemplate:          fr.Route.Cache.Key,
		FailMode:             fr.Route.Cache.FailMode,
		OperationTimeout:     fr.Route.Cache.OperationTimeout.Duration,
		TTL:                  fr.Route.Cache.TTL.Duration,
		TTLJitter:            fr.Route.Cache.TTLJitter,
		KeyQuery:             buildCacheKeyQuery(fr.Route.Cache.KeyQuery),
		StaleIfError:         fr.Route.Cache.StaleIfError.Duration,
		StaleWhileRevalidate: fr.Route.Cache.StaleWhileRevalidate.Duration,
		ContentTypes:         fr.Route.Cache.ContentTypes,
		ResponseTTLRules:     buildResponseTTLRules(fr.Route.Cache.ResponseTTLRules),
		ResponseTags:         buildResponseTags(fr.Route.Cache.ResponseTags),
		Namespaces:           fr.Route.Cache.Namespaces,
		Bypass:               buildCacheBypass(fr.Route.Cache.Bypass),
		Coalesce:             buildCacheCoalesce(fr.Route.Cache.Coalesce),
		MaxEntries:           fr.Route.Cache.MaxEntries,
		MaxBodySize:          fr.Route.Cache.MaxBodySize,
		MaxRequestBodySize:   fr.Route.Cache.MaxRequestBodySize,
		Tags:                 fr.Route.Cache.Tags,
		VaryHeaders:          fr.Route.Cache.VaryHeaders,
		CacheStatuses:        fr.Route.Cache.CacheStatuses,
	}
	if len(fr.Route.Cache.TTLRules) > 0 {
		cacheCfg.TTLRules = make([]cache.TTLRule, 0, len(fr.Route.Cache.TTLRules))
		for _, rule := range fr.Route.Cache.TTLRules {
			cacheCfg.TTLRules = append(cacheCfg.TTLRules, cache.TTLRule{
				When: rule.When,
				From: rule.From,
				To:   rule.To,
				TTL:  rule.TTL.Duration,
			})
		}
	}
	if len(fr.Route.Cache.Methods) > 0 {
		cacheCfg.Methods = make(map[string]struct{}, len(fr.Route.Cache.Methods))
		for _, m := range fr.Route.Cache.Methods {
			cacheCfg.Methods[strings.ToUpper(m)] = struct{}{}
		}
	}
	rt.cacheConfig = cacheCfg
	logger.Info("response caching enabled",
		"route", key,
		"store", cacheCfg.Store,
		"ttl", cacheCfg.TTL,
		"max_entries", cacheCfg.MaxEntries,
	)
}

func (r *Router) setupCacheInvalidation(rt *route, fr config.FlatRoute, key string, logger *slog.Logger) {
	r.ensureResponseCache(logger)
	rt.cacheInvalidation = &cache.InvalidationConfig{
		RouteKey:         key,
		Store:            fr.Route.CacheInvalidate.Store,
		OperationTimeout: fr.Route.CacheInvalidate.OperationTimeout.Duration,
		Tags:             fr.Route.CacheInvalidate.Tags,
		BumpNamespaces:   fr.Route.CacheInvalidate.BumpNamespaces,
		Debounce:         fr.Route.CacheInvalidate.Debounce.Duration,
		OnStatus:         fr.Route.CacheInvalidate.OnStatus,
	}
	logger.Info("response cache invalidation enabled",
		"route", key,
		"store", rt.cacheInvalidation.Store,
		"tags", len(rt.cacheInvalidation.Tags),
	)
}

func buildCacheKeyQuery(cfg *config.CacheKeyQueryConfig) *cache.KeyQueryConfig {
	if cfg == nil {
		return nil
	}
	return &cache.KeyQueryConfig{
		Include:   append([]string(nil), cfg.Include...),
		Exclude:   append([]string(nil), cfg.Exclude...),
		Sort:      cfg.Sort,
		DropEmpty: cfg.DropEmpty,
	}
}

func buildResponseTTLRules(rules []config.CacheResponseTTLRule) []cache.ResponseTTLRule {
	out := make([]cache.ResponseTTLRule, 0, len(rules))
	for _, rule := range rules {
		out = append(out, cache.ResponseTTLRule{
			When:   rule.When,
			Header: rule.Header,
			Value:  rule.Value,
			TTL:    rule.TTL.Duration,
		})
	}
	return out
}

func buildResponseTags(tags []config.CacheResponseTag) []cache.ResponseTag {
	out := make([]cache.ResponseTag, 0, len(tags))
	for _, tag := range tags {
		out = append(out, cache.ResponseTag{
			Header: tag.Header,
			Prefix: tag.Prefix,
		})
	}
	return out
}

func buildCacheBypass(cfg *config.CacheBypassConfig) *cache.BypassConfig {
	if cfg == nil {
		return nil
	}
	out := &cache.BypassConfig{
		Headers: make([]cache.BypassHeader, 0, len(cfg.Headers)),
	}
	for _, h := range cfg.Headers {
		out.Headers = append(out.Headers, cache.BypassHeader{
			Name:                h.Name,
			Value:               h.Value,
			RequireGatewayScope: h.RequireGatewayScope,
		})
	}
	return out
}

func buildCacheCoalesce(cfg *config.CacheCoalesceConfig) *cache.CoalesceConfig {
	if cfg == nil {
		return nil
	}
	return &cache.CoalesceConfig{
		Enabled:           cfg.Enabled,
		Wait:              cfg.Wait.Duration,
		WaitTimeoutStatus: cfg.WaitTimeoutStatus,
	}
}

func (r *Router) ensureResponseCache(logger *slog.Logger) {
	if r.responseCache != nil {
		return
	}
	var opts []cache.Option
	if r.metrics != nil {
		opts = append(opts, cache.WithStatsRecorder(r.metrics))
	}
	if r.redisClient != nil {
		keyPrefix := "csar:"
		if r.cfg != nil && r.cfg.Redis != nil && r.cfg.Redis.KeyPrefix != "" {
			keyPrefix = r.cfg.Redis.KeyPrefix
		}
		opts = append(opts, cache.WithRedisStore(cache.NewRedisStore(r.redisClient, keyPrefix)))
	}
	r.responseCache = cache.NewResponseCache(logger, opts...)
}

func buildSessionTransport(policy *config.BackendTLSPolicy) (*http.Transport, error) {
	tlsCfg, err := tlsx.NewClientTLSConfig(tlsx.ClientConfig{
		CAFile:             policy.CAFile,
		CertFile:           policy.CertFile,
		KeyFile:            policy.KeyFile,
		InsecureSkipVerify: policy.InsecureSkipVerify,
	})
	if err != nil {
		return nil, err
	}
	return &http.Transport{TLSClientConfig: tlsCfg}, nil
}
