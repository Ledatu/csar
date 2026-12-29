package router

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar-core/httpmiddleware"
	"github.com/ledatu/csar/internal/apierror"
	"github.com/ledatu/csar/internal/authn"
	"github.com/ledatu/csar/internal/proxy"
	"github.com/ledatu/csar/internal/resilience"
	"github.com/ledatu/csar/internal/throttle"
	"github.com/ledatu/csar/pkg/middleware"
	"github.com/ledatu/csar/pkg/middleware/authzmw"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// ProtocolVersion is the CSAR wire protocol version.
// Bump when breaking changes are made to header semantics.
const ProtocolVersion = "1"

const csarStatusThrottleUnavailable = "throttle_unavailable"

// requestID extracts the request ID from the request using the configured header.
func (r *Router) requestID(req *http.Request) string {
	return req.Header.Get(r.reqIDHeader)
}

// ServeHTTP implements the http.Handler interface.
// Pipeline: match route -> strip sensitive headers -> security inject -> throttle.Wait -> circuit_breaker -> proxy.Forward
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// Emit protocol version on every response so SDK clients can detect compatibility.
	w.Header().Set("X-CSAR-Protocol-Version", ProtocolVersion)

	// Debug/traceability headers: generate X-Request-ID if not present.
	reqIDHeader := r.reqIDHeader
	requestID := req.Header.Get(reqIDHeader)
	if requestID == "" {
		requestID = uuid.New().String()
		req.Header.Set(reqIDHeader, requestID)
	}
	w.Header().Set(reqIDHeader, requestID)

	rt, captures := r.matchRoute(req.Method, req.URL.Path)
	if rt == nil {
		apierror.New(apierror.CodeRouteNotFound, http.StatusNotFound,
			"no route matched").WithDetail(req.Method + " " + req.URL.Path).
			WithRequestID(requestID).Write(w)
		return
	}

	req = consumeObservation(req, rt.config.Traffic)
	state := &auditRequestState{stage: "authentication", operationID: uuid.NewString()}
	req = req.WithContext(context.WithValue(req.Context(), auditRequestKey{}, state))
	gatewayctx.StripTrusted(req.Header)
	handler := r.wrapUpstreamWithAudit(rt, http.HandlerFunc(func(aw http.ResponseWriter, ar *http.Request) {
		r.serveMatchedRoute(aw, ar, rt, captures)
	}))
	if rt.responseWrapper != nil {
		handler = rt.responseWrapper(handler)
	}
	handler.ServeHTTP(w, req)
}

func (r *Router) serveMatchedRoute(w http.ResponseWriter, req *http.Request, rt *route, captures []string) {
	// Build path variable map from regex captures BEFORE path rewrite.
	// captures[0] is the full match; captures[1..n] correspond to pathVarNames.
	if len(rt.pathVarNames) > 0 && len(captures) > len(rt.pathVarNames) {
		pathVars := make(map[string]string, len(rt.pathVarNames))
		for i, name := range rt.pathVarNames {
			pathVars[name] = captures[i+1]
		}
		req = req.WithContext(authzmw.WithPathVars(req.Context(), pathVars))
	}

	// Emit route ID debug header when enabled.
	if r.cfg.DebugHeaders != nil && r.cfg.DebugHeaders.Enabled {
		emitRouteID := r.cfg.DebugHeaders.EmitRouteID == nil || *r.cfg.DebugHeaders.EmitRouteID
		if emitRouteID {
			w.Header().Set("X-CSAR-Route-ID", rt.routeKey)
		}
	}

	// Origin proofs bind the incoming path. Defer its backend rewrite until
	// after verification/forwarding; legacy routes retain their existing order.
	if r.originReceivers[rt.routeKey] == "" {
		rt.rewriteRequestPath(req)
	}

	// Step -2: CORS preflight handling (checked before IP access control).
	// This allows browsers to make OPTIONS preflight requests even from
	// restricted networks (audit §3.2 Criticism 5).
	if rt.corsConfig != nil {
		reqIDHeader := r.reqIDHeader
		if reqIDHeader == "" {
			reqIDHeader = "X-Request-ID"
		}
		csarExposed := []string{
			"X-CSAR-Wait-MS", "X-CSAR-Status", "Retry-After",
			"X-CSAR-Protocol-Version", reqIDHeader, "X-CSAR-Route-ID",
		}
		corsMw := httpmiddleware.CORS(&httpmiddleware.CORSConfig{
			AllowedOrigins:   rt.corsConfig.AllowedOrigins,
			AllowedMethods:   rt.corsConfig.AllowedMethods,
			AllowedHeaders:   rt.corsConfig.AllowedHeaders,
			ExposedHeaders:   append(rt.corsConfig.ExposedHeaders, csarExposed...),
			AllowCredentials: rt.corsConfig.AllowCredentials,
			MaxAge:           rt.corsConfig.MaxAge,
		})

		// For OPTIONS preflight, handle immediately without further pipeline.
		if req.Method == http.MethodOptions && req.Header.Get("Origin") != "" {
			corsMw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, req)
			return
		}

		// For normal requests, wrap the remaining pipeline with CORS headers.
		corsMw(http.HandlerFunc(func(cw http.ResponseWriter, cr *http.Request) {
			r.serveWithIPCheck(cw, cr, rt)
		})).ServeHTTP(w, req)
		return
	}

	r.serveWithIPCheck(w, req, rt)
}

// serveWithIPCheck continues the pipeline after CORS processing.
func (r *Router) serveWithIPCheck(w http.ResponseWriter, req *http.Request, rt *route) {
	// Step -1: IP access control (checked before anything else)
	if !r.checkIPAccess(rt, req) {
		clientIP := extractClientIP(req, rt.trustProxy, rt.trustedProxyCIDRs)
		r.logger.Warn("request denied by IP allowlist",
			"client_ip", clientIP,
			"route", rt.routeKey,
		)
		apierror.New(apierror.CodeAccessDenied, http.StatusForbidden,
			"access denied").WithDetail("client_ip: " + clientIP).
			WithRequestID(r.requestID(req)).Write(w)
		return
	}

	// Start tracing span
	var span trace.Span
	if r.telemetry != nil {
		req, span = r.telemetry.StartSpan(req, "csar.route",
			attribute.String("csar.route", rt.routeKey),
			attribute.String("http.method", req.Method),
			attribute.String("http.path", req.URL.Path),
		)
		defer span.End()
	}

	// Gateway identity headers are asserted by this router only. Drop whatever
	// the client sent before any validator re-injects the values it vouches
	// for, so a backend never sees a spoofed subject, tenant, role, or
	// authz decision — including on routes without inbound auth.
	gatewayctx.StripTrusted(req.Header)

	// Authentication completes before any authorization or cache access.
	if rt.authentication != nil {
		rt.authentication.ServeHTTP(w, req)
		return
	}
	r.serveAfterJWT(w, req, rt)
}

// serveAfterJWT runs authz evaluation if configured, then continues to serveAfterAuth.
//
// Every auth branch in serveWithIPCheck (session, jwt, none) funnels through
// here before any backend dispatch, which makes it the one place guaranteed to
// run on every proxied request.
func (r *Router) serveAfterJWT(w http.ResponseWriter, req *http.Request, rt *route) {
	req = withOriginBinding(req, rt.config.OriginBinding == "account")
	if authn.RejectUnconsumedOrigin(req) != nil {
		apierror.New(apierror.CodeAuthFailed, http.StatusUnauthorized, "unsupported origin context").Write(w)
		return
	}
	auditIdentity(req, rt)
	auditStage(req, "authorization")
	// The gateway credential is hop-by-hop: inbound auth has already consumed
	// it, and it must never reach a backend — least of all an external upstream
	// on a route that proxies headers verbatim. Unconditional by design: routes
	// with no auth and no security profile need this too.
	req.Header.Del(gatewayctx.HeaderCsarAuthorization)

	if rt.authzConfig != nil && r.authzClient != nil {
		mw := authzmw.New(r.authzClient, r.requestID)
		wrapped := mw.Wrap(authzmw.Config{
			RouteConfig: rt.authzConfig,
		}, http.HandlerFunc(func(aw http.ResponseWriter, ar *http.Request) {
			r.serveAfterAuth(aw, ar, rt)
		}))
		wrapped.ServeHTTP(w, req)
		return
	}

	r.serveAfterAuth(w, req, rt)
}

// serveAfterAuth runs the pipeline after inbound JWT validation.
// Pipeline continues: static headers -> security inject -> throttle -> circuit breaker -> proxy.
func (r *Router) serveAfterAuth(w http.ResponseWriter, req *http.Request, rt *route) {
	if validateOriginResource(req) != nil {
		apierror.New(apierror.CodeAccessDenied, http.StatusForbidden, "origin resource mismatch").Write(w)
		return
	}
	auditAuthorizedContext(req)
	if !r.admitUsage(w, req, rt) {
		return
	}
	auditStage(req, "security")
	if t := rt.config.Traffic; t != nil && t.Selection != nil {
		ctx, err := trafficContext(req.Context(), t.Selection)
		if err != nil {
			w.Header().Set(apierror.DispatchHeader, apierror.NotDispatched)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req = req.WithContext(ctx)
	}
	// Step 0b-0: Inject static headers from x-csar-headers.
	// These are fixed per-route headers like User-Agent or x-client-secret
	// that don't need KMS decryption.
	for k, v := range rt.config.Headers {
		req.Header.Set(k, v)
	}

	// Step 0b-1: Security — strip incoming headers and inject decrypted tokens.
	// The router refuses to start if security config is set without an injector,
	// so authInjector is guaranteed non-nil here. The nil check is purely defensive.
	if len(rt.config.Security) > 0 && len(rt.injectHeaders) > 0 {
		// Strip all client-supplied values for inject headers to prevent spoofing.
		for _, h := range rt.injectHeaders {
			req.Header.Del(h)
		}

		if r.authInjector == nil {
			apierror.New(apierror.CodeSecurityError, http.StatusInternalServerError,
				"security injection required but not configured").
				WithRequestID(r.requestID(req)).Write(w)
			return
		}

		// Build a handler chain: pipeline <- security[n-1] <- ... <- security[0].
		// Each Wrap call creates a handler that resolves + injects one credential,
		// then calls the next handler in the chain.
		//
		// Query param stripping: To avoid the multi-credential ordering bug where
		// entry A strips a {query.*} param that entry B still needs, we collect
		// ALL referenced query keys first, inject all credentials, then strip once
		// before proxying (at the innermost handler, after all Wraps have run).

		// Collect query params to strip from all security entries that have strip enabled.
		var stripRefs []string
		for _, sec := range rt.config.Security {
			if sec.ShouldStripTokenParams() {
				stripRefs = append(stripRefs, sec.TokenRef)
			}
		}
		stripKeys := middleware.CollectQueryPlaceholders(stripRefs...)

		var handler http.Handler = http.HandlerFunc(func(iw http.ResponseWriter, ir *http.Request) {
			// Snapshot the original query values for throttle key resolution
			// BEFORE stripping. StripQueryKeys mutates ir.URL.RawQuery in
			// place, which would cause DynamicThrottler to resolve
			// {query.id} → "_unknown_" for the shared *url.URL.
			var origQuery = ir.URL.Query() // parsed copy — survives the strip

			// Strip consumed query params ONCE, after all credentials have been resolved.
			middleware.StripQueryKeys(ir, stripKeys)

			// Inject the pre-strip snapshot so DynamicThrottler.resolveKey
			// finds the original values when resolving {query.*} keys.
			ir = ir.WithContext(throttle.WithOriginalQuery(ir.Context(), origQuery))

			r.servePipeline(iw, ir, rt)
		})
		for i := len(rt.config.Security) - 1; i >= 0; i-- {
			sec := rt.config.Security[i]
			authCfg := middleware.AuthInjectorConfig{
				RejectOnUnauthorized: rt.rejectCredentialUnauthorized && strings.EqualFold(sec.InjectHeader, rt.rejectionHeader),
				TokenRef:             sec.TokenRef,
				KMSKeyID:             sec.KMSKeyID,
				InjectHeader:         sec.InjectHeader,
				InjectFormat:         sec.InjectFormat,
				OnKMSError:           sec.OnKMSError,
				TokenVersion:         sec.TokenVersion,
			}
			handler = r.authInjector.Wrap(authCfg, handler)
		}
		handler.ServeHTTP(w, req)
		return
	}

	r.servePipeline(w, req, rt)
}

// writeThrottleUnavailable rejects a request whose throttle backend failed.
// It stays fail-closed but omits Retry-After and X-CSAR-Wait-MS, so clients do
// not mistake an infrastructure failure for a rate limit and back off for
// max_wait.
func (r *Router) writeThrottleUnavailable(w http.ResponseWriter, req *http.Request, rt *route, err error) {
	r.logger.Error("throttle backend unavailable, request rejected",
		"route", rt.routeKey,
		"path", req.URL.Path,
		"method", req.Method,
		"error", err,
	)
	w.Header().Set("X-CSAR-Status", csarStatusThrottleUnavailable)
	if r.metrics != nil {
		r.metrics.RecordSDKThrottled(rt.routeKey, csarStatusThrottleUnavailable)
	}
	apierror.New(apierror.CodeThrottleUnavailable, http.StatusServiceUnavailable,
		"rate limiter unavailable").WithRequestID(r.requestID(req)).Write(w)
}

// servePipeline runs the throttle -> circuit breaker -> proxy pipeline.
//
// csar-ts protocol: The router emits X-CSAR-Status and X-CSAR-Wait-MS headers
// so the csar-ts client SDK can distinguish throttle vs circuit-breaker vs success.
// On a throttled 503 X-CSAR-Wait-MS is the wait the SDK should apply before
// retrying (SDKs prefer it over Retry-After); on success it is the time the
// request spent queued.
// See: https://github.com/ledatu/csar-ts
func (r *Router) servePipeline(w http.ResponseWriter, req *http.Request, rt *route) {
	auditStage(req, "admission")
	if state := auditState(req); state != nil {
		auditSecrets(req, state)
	}
	var totalWait time.Duration

	// ── csar-ts observability: handle client-reported RPS hint ──────────
	if clientLimit := req.Header.Get("X-CSAR-Client-Limit"); clientLimit != "" {
		if r.metrics != nil {
			r.metrics.RecordSDKClientLimitPresence(rt.routeKey)
		}
		clientLimitMode := ""
		if rt.config.Traffic != nil {
			clientLimitMode = rt.config.Traffic.ClientLimitMode
		}
		switch clientLimitMode {
		case "enforce":
			if rps, err := strconv.ParseFloat(clientLimit, 64); err == nil && rps > 0 {
				if recv, ok := rt.throttler.(throttle.ClientHintReceiver); ok {
					recv.ApplyClientHint(rps)
				}
			}
			r.logger.Debug("client RPS hint enforced",
				"X-CSAR-Client-Limit", clientLimit,
				"route", rt.routeKey,
			)
		case "advisory":
			r.logger.Info("client RPS hint (advisory)",
				"X-CSAR-Client-Limit", clientLimit,
				"route", rt.routeKey,
			)
		default:
			r.logger.Debug("client RPS hint received",
				"X-CSAR-Client-Limit", clientLimit,
				"route", rt.routeKey,
			)
		}
	}

	// Step 0: Global throttle (fast in-memory counter, checked first)
	if globalT := r.globalThrottle; globalT != nil {
		waitStart := time.Now()
		if err := globalT.Wait(req.Context()); err != nil {
			r.logger.Warn("request throttled by global limit",
				"path", req.URL.Path,
				"method", req.Method,
				"error", err,
			)
			retryAfterSec := globalT.EstimateRetryAfter()
			w.Header().Set(apierror.DispatchHeader, apierror.NotDispatched)
			w.Header().Set("X-CSAR-Status", "throttled")
			w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
			w.Header().Set("X-CSAR-Wait-MS", strconv.Itoa(retryAfterSec*1000))
			if r.metrics != nil {
				r.metrics.RecordSDKThrottled(rt.routeKey, "throttled")
			}
			apierror.New(apierror.CodeThrottled, http.StatusServiceUnavailable,
				"global rate limit exceeded").WithRetryAfterMS(int64(retryAfterSec) * 1000).
				WithDetail(err.Error()).WithRequestID(r.requestID(req)).Write(w)
			return
		}
		totalWait += time.Since(waitStart)
	}

	// Step 1: Per-route throttle (smoothing — wait instead of reject)
	if rt.throttler != nil {
		// Check exclude-IPs: skip throttle if client IP is in the exclusion list.
		skipThrottle := false
		if len(rt.excludeIPs) > 0 {
			clientIP := extractClientIP(req, rt.trustProxy, rt.trustedProxyCIDRs)
			ip := net.ParseIP(clientIP)
			if ip != nil {
				for _, cidr := range rt.excludeIPs {
					if cidr.Contains(ip) {
						skipThrottle = true
						break
					}
				}
			}
		}

		if !skipThrottle {
			// Determine which throttler to use: check VIP overrides first.
			activeThrottler := rt.throttler
			for _, vo := range rt.vipOverrides {
				headerVal := req.Header.Get(vo.header)
				if headerVal != "" {
					if altThrottler, ok := vo.values[headerVal]; ok {
						activeThrottler = altThrottler
						break
					}
				}
			}

			// Update queue depth metric
			if r.metrics != nil {
				r.metrics.SetThrottleQueueDepth(rt.routeKey, activeThrottler.Waiting()+1)
			}

			// Store request in context for dynamic key resolution.
			ctx := throttle.WithRequest(req.Context(), req)

			waitStart := time.Now()
			err := activeThrottler.Wait(ctx)
			waitDur := time.Since(waitStart)
			totalWait += waitDur

			if r.metrics != nil {
				r.metrics.SetThrottleQueueDepth(rt.routeKey, activeThrottler.Waiting())
			}

			if errors.Is(err, throttle.ErrBackendUnavailable) {
				r.writeThrottleUnavailable(w, req, rt, err)
				return
			}

			if err != nil {
				if r.metrics != nil {
					r.metrics.RecordThrottleWait(rt.routeKey, waitDur, true)
				}
				r.logger.Warn("request throttled",
					"path", req.URL.Path,
					"method", req.Method,
					"error", err,
				)
				// csar-ts protocol: X-CSAR-Status: throttled + Retry-After.
				// GCRA throttlers report the exact distance to the key's next
				// slot; otherwise estimate from the throttler's real state
				// (rate, queue depth, suspension), falling back to max_wait.
				retryAfterMS := int64(1000)
				var nextSlot *throttle.RetryAfterError
				if errors.As(err, &nextSlot) {
					retryAfterMS = nextSlot.Wait.Milliseconds()
				} else if est, ok := activeThrottler.(throttle.RetryEstimator); ok {
					retryAfterMS = int64(est.EstimateRetryAfter()) * 1000
				} else if rt.config.Traffic != nil && rt.config.Traffic.MaxWait.Duration > 0 {
					retryAfterMS = rt.config.Traffic.MaxWait.Milliseconds()
				}
				retryAfter := int(math.Ceil(float64(retryAfterMS) / 1000))
				if retryAfter < 1 {
					retryAfter = 1
				}
				w.Header().Set(apierror.DispatchHeader, apierror.NotDispatched)
				w.Header().Set("X-CSAR-Status", "throttled")
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				w.Header().Set("X-CSAR-Wait-MS", strconv.FormatInt(retryAfterMS, 10))
				if r.metrics != nil {
					r.metrics.RecordSDKThrottled(rt.routeKey, "throttled")
				}
				apierror.New(apierror.CodeThrottled, http.StatusServiceUnavailable,
					"service temporarily unavailable").WithRetryAfterMS(retryAfterMS).
					WithDetail(err.Error()).WithRequestID(r.requestID(req)).Write(w)
				return
			}

			if r.metrics != nil {
				r.metrics.RecordThrottleWait(rt.routeKey, waitDur, false)
			}
		}
	}

	// Set X-CSAR-Wait-MS response header with actual wait duration.
	// Also inject into the request context so the value survives through
	// httputil.ReverseProxy (which replaces the ResponseWriter's header map).
	// Always inject protocol version into context for proxy passthrough.
	// Always inject protocol version into context for proxy passthrough.
	{
		ctx := proxy.WithProtocolVersion(req.Context(), ProtocolVersion)
		if rt.corsConfig != nil {
			ctx = proxy.WithStripUpstreamCORS(ctx)
		}
		if totalWait > 0 {
			// Honor per-route protocol policy for wait-MS emission.
			emitWaitMS := true
			if rt.config.Protocol != nil && rt.config.Protocol.EmitWaitMS != nil {
				emitWaitMS = *rt.config.Protocol.EmitWaitMS
			}
			if emitWaitMS {
				waitMS := strconv.FormatInt(totalWait.Milliseconds(), 10)
				w.Header().Set("X-CSAR-Wait-MS", waitMS)
				ctx = proxy.WithCSARHeaders(ctx, waitMS, "", "")
				if r.metrics != nil {
					r.metrics.RecordSDKWaitEmitted(rt.routeKey, float64(totalWait.Milliseconds()))
				}
			}
		}
		req = req.WithContext(ctx)
	}

	// Step 2: Circuit breaker
	if rt.circuitBreaker != nil {
		if r.metrics != nil {
			r.metrics.SetCircuitBreakerState(rt.routeKey, int(rt.circuitBreaker.State()))
		}

		proxyCalled := false
		err := rt.circuitBreaker.Execute(func() error {
			proxyCalled = true
			// Step 3: Proxy to upstream (inside circuit breaker)
			rec := &statusCapture{ResponseWriter: w, statusCode: 200}
			upstreamStart := time.Now()
			r.serveUpstream(rec, req, rt)
			upstreamDur := time.Since(upstreamStart)

			if r.metrics != nil {
				r.metrics.RecordUpstream(rt.routeKey, rec.statusCode, upstreamDur)
			}

			if rec.statusCode >= 500 {
				return fmt.Errorf("upstream returned %d", rec.statusCode)
			}
			return nil
		})

		if err != nil {
			if r.metrics != nil {
				r.metrics.SetCircuitBreakerState(rt.routeKey, int(rt.circuitBreaker.State()))
				if rt.circuitBreaker.State() == resilience.StateOpen {
					r.metrics.RecordCircuitBreakerTrip(rt.routeKey)
				}
			}
			// Only write an error response if the proxy was never called
			// (circuit was already open). If the proxy was called and
			// returned 5xx, the response is already written to the client.
			if !proxyCalled {
				cbState := rt.circuitBreaker.State()
				csarStatus := "circuit_open"
				if cbState == resilience.StateHalfOpen {
					csarStatus = "circuit_half_open"
				}
				cbTimeout := rt.circuitBreaker.TimeoutDuration()
				retryAfterSecs := int(cbTimeout.Seconds())
				if retryAfterSecs < 1 {
					retryAfterSecs = 1
				}
				w.Header().Set("X-CSAR-Status", csarStatus)
				w.Header().Set("Retry-After", strconv.Itoa(retryAfterSecs))
				if r.metrics != nil {
					r.metrics.RecordSDKCircuitOpen(rt.routeKey)
				}
				apierror.New(apierror.CodeCircuitOpen, http.StatusServiceUnavailable,
					"circuit breaker open").WithRetryAfterMS(int64(retryAfterSecs) * 1000).
					WithDetail(csarStatus).WithRequestID(r.requestID(req)).Write(w)
			}
		}
		return
	}

	// Step 3 (no circuit breaker): Proxy to upstream directly
	upstreamStart := time.Now()
	r.serveUpstream(w, req, rt)
	if r.metrics != nil {
		r.metrics.RecordUpstream(rt.routeKey, 0, time.Since(upstreamStart))
	}
}

func (r *Router) serveUpstream(w http.ResponseWriter, req *http.Request, rt *route) {
	if r.originReceivers[rt.routeKey] != "" {
		_, resource, account, err := r.verifiedOriginSource(req, rt.config.OriginBinding == "account")
		if err != nil || isStreamingRequest(req) {
			apierror.New(apierror.CodeAuthFailed, http.StatusUnauthorized, "verified origin source expired or unsupported").Write(w)
			return
		}
		if account == nil {
			req.Header.Set(gatewayctx.HeaderTenant, resource)
		} else {
			req.Header.Del(gatewayctx.HeaderTenant)
		}
	}
	// A throttle wait may outlive a proof that was valid at ingress.
	if validateOriginResource(req) != nil {
		apierror.New(apierror.CodeAccessDenied, http.StatusForbidden, "origin context expired or mismatched").Write(w)
		return
	}
	if !r.confirmReadRelease(w, req, rt) {
		return
	}
	if state := auditState(req); state != nil {
		state.upstream = true
		state.stage = "upstream"
	}
	if rt.upstreamTimeout <= 0 || isStreamingRequest(req) {
		r.serveProtectedRelease(w, req, rt)
		return
	}

	ctx, cancel := context.WithTimeout(req.Context(), rt.upstreamTimeout)
	defer cancel()
	req = req.WithContext(ctx)
	w.Header().Set("X-CSAR-Upstream-Timeout-MS", strconv.FormatInt(rt.upstreamTimeout.Milliseconds(), 10))
	r.serveProtectedRelease(w, req, rt)
}

// upstreamHandler returns the handler that proxies to the upstream.
// Applies middleware layers in order: DLP wraps retry wraps proxy.
// Multi-tenant routing replaces the proxy entirely.
//
// Streaming protocol bypass (audit §3.2): WebSocket upgrades and SSE
// connections skip DLP and Retry middleware to avoid buffering breakage.
func (r *Router) upstreamHandler(rt *route) http.Handler {
	inner := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Streaming protocol bypass: skip buffering middleware for WebSocket/SSE.
		if isStreamingRequest(req) {
			r.logger.Debug("streaming protocol detected, bypassing DLP/Retry",
				"route", rt.routeKey,
				"upgrade", req.Header.Get("Connection"),
			)
			r.baseProxy(rt).ServeHTTP(w, req)
			return
		}

		// Base handler: tenant routing OR retry-wrapped proxy OR plain proxy.
		// Chain: retry → backpressure → proxy (all optional layers).
		handler := r.baseProxy(rt)
		if rt.backpressureHandler != nil {
			handler = rt.backpressureHandler
		}
		if rt.retryHandler != nil {
			handler = rt.retryHandler
		}

		// Wrap with DLP redaction (audit §3.3.2).
		if rt.dlpConfig != nil && r.dlpRedactor != nil {
			handler = r.dlpRedactor.Wrap(*rt.dlpConfig, handler)
		}

		if r.originReceivers[rt.routeKey] != "" && rt.pathRewrite != "" {
			next := handler
			handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				out := req.Clone(req.Context())
				rt.rewriteRequestPath(out)
				next.ServeHTTP(w, out)
			})
		}

		// Wrap with response caching (audit §3.3).
		handler = r.forwardOrigin(rt, handler)
		if rt.cacheConfig != nil && r.responseCache != nil {
			handler = r.responseCache.Wrap(*rt.cacheConfig, handler)
		}

		if rt.cacheInvalidation != nil && r.responseCache != nil {
			handler = r.responseCache.WrapInvalidation(*rt.cacheInvalidation, handler)
		}

		handler.ServeHTTP(w, req)
	})
	return inner
}

// baseProxy returns the base proxy handler (tenant routing or direct proxy).
func (r *Router) baseProxy(rt *route) http.Handler {
	if rt.tenantConfig != nil && r.tenantRouter != nil {
		return r.tenantRouter.Proxy(*rt.tenantConfig, nil)
	}
	if rt.loadBalancer != nil {
		return rt.loadBalancer
	}
	return rt.proxy
}

// isStreamingRequest detects WebSocket upgrade requests and SSE connections.
// These must bypass buffering middleware (DLP, Retry) to function correctly.
func isStreamingRequest(r *http.Request) bool {
	// WebSocket: Connection: Upgrade + Upgrade: websocket
	conn := strings.ToLower(r.Header.Get("Connection"))
	upgrade := strings.ToLower(r.Header.Get("Upgrade"))
	if strings.Contains(conn, "upgrade") && upgrade == "websocket" {
		return true
	}
	// An explicitly account-bound JSON POST may offer both response formats.
	// MCP requires those offers to reach its transport unchanged, even when the
	// endpoint returns finite JSON. Keep the bounded origin/audit/timeout path.
	if accountJSONResponse(r) {
		return false
	}

	// SSE: Accept: text/event-stream
	accept := r.Header.Get("Accept")
	return strings.Contains(accept, "text/event-stream")
}

// statusCapture captures the HTTP status code without blocking the response.
type statusCapture struct {
	http.ResponseWriter
	statusCode int
}

func (s *statusCapture) WriteHeader(code int) {
	s.statusCode = code
	s.ResponseWriter.WriteHeader(code)
}

// Origin routes call this only on a backend-dispatch clone. Legacy routes
// retain their existing ingress rewrite behavior.
func (rt *route) rewriteRequestPath(req *http.Request) {
	if rt.pathRewrite == "" || rt.pathPattern == nil {
		return
	}
	req.URL.Path = rt.pathPattern.ReplaceAllString(req.URL.Path, rt.pathRewrite)
	req.URL.RawPath = ""
}
