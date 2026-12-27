package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ledatu/csar/internal/apierror"
)

// ── Context-based header passthrough ─────────────────────────────────
// httputil.ReverseProxy adds upstream headers to the ResponseWriter's map.
// Trusted protocol values travel in context and replace the upstream values;
// preexisting writer copies must be removed to avoid duplicate scalar headers.

// csarCtxKey is an unexported type for CSAR header context keys.
type csarCtxKey struct{ name string }

var (
	ctxKeyWaitMS                  = csarCtxKey{"X-CSAR-Wait-MS"}
	ctxKeyStatus                  = csarCtxKey{"X-CSAR-Status"}
	ctxKeyRetryAftr               = csarCtxKey{"Retry-After"}
	ctxKeyProtoVer                = csarCtxKey{"X-CSAR-Protocol-Version"}
	ctxKeyStripCORS               = csarCtxKey{"strip-upstream-cors"}
	ctxKeyResponseObserver        = csarCtxKey{"response-observer"}
	ctxKeyResponseHeadersObserver = csarCtxKey{"response-headers-observer"}
)

var protocolHeaderKeys = [...]csarCtxKey{ctxKeyWaitMS, ctxKeyStatus, ctxKeyRetryAftr, ctxKeyProtoVer}

func applyProtocolHeaders(headers http.Header, ctx context.Context) {
	for _, key := range protocolHeaderKeys {
		if value, ok := ctx.Value(key).(string); ok && value != "" {
			headers.Set(key.name, value)
		}
	}
}

// WithResponseObserver records the latest proxy attempt HTTP status, or 0 for a
// transport failure. The callback runs synchronously in ModifyResponse or ErrorHandler;
// it must not write to the client. It is request-local and survives retries.
func WithResponseObserver(ctx context.Context, observe func(status int)) context.Context {
	previous, _ := ctx.Value(ctxKeyResponseObserver).(func(int))
	return context.WithValue(ctx, ctxKeyResponseObserver, func(code int) {
		if previous != nil {
			previous(code)
		}
		observe(code)
	})
}

func observeResponse(ctx context.Context, status int) {
	if observe, ok := ctx.Value(ctxKeyResponseObserver).(func(int)); ok {
		observe(status)
	}
}

// Retain unconditional stripping of the retired private header for privacy.
// Its decoder and all protocol-specific router handling have been removed.
const retiredAuditHeader = "X-Aurum-MCP-Audit"

// WithResponseHeadersObserver observes upstream headers before private metadata
// is stripped. The callback must not retain or modify the headers. It receives
// nil on transport failure so a previous attempt cannot become the final audit.
func WithResponseHeadersObserver(ctx context.Context, observe func(http.Header)) context.Context {
	return context.WithValue(ctx, ctxKeyResponseHeadersObserver, observe)
}

func observeResponseHeaders(ctx context.Context, headers http.Header) {
	if observe, ok := ctx.Value(ctxKeyResponseHeadersObserver).(func(http.Header)); ok {
		observe(headers)
	}
}

// WithCSARHeaders stores X-CSAR-Wait-MS, X-CSAR-Status, Retry-After, and
// X-CSAR-Protocol-Version values in the request context so they survive
// the ReverseProxy round-trip. Empty values are ignored.
func WithCSARHeaders(ctx context.Context, waitMS, status, retryAfter string) context.Context {
	if waitMS != "" {
		ctx = context.WithValue(ctx, ctxKeyWaitMS, waitMS)
	}
	if status != "" {
		ctx = context.WithValue(ctx, ctxKeyStatus, status)
	}
	if retryAfter != "" {
		ctx = context.WithValue(ctx, ctxKeyRetryAftr, retryAfter)
	}
	return ctx
}

// WithProtocolVersion stores the protocol version in context for proxy passthrough.
func WithProtocolVersion(ctx context.Context, version string) context.Context {
	if version != "" {
		ctx = context.WithValue(ctx, ctxKeyProtoVer, version)
	}
	return ctx
}

// WithStripUpstreamCORS marks a proxied request whose upstream CORS response
// headers must be removed before CSAR's own CORS headers are sent.
func WithStripUpstreamCORS(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxKeyStripCORS, true)
}

// ShouldStripUpstreamCORS reports whether upstream CORS headers should be
// removed from the proxied response.
func ShouldStripUpstreamCORS(ctx context.Context) bool {
	v, _ := ctx.Value(ctxKeyStripCORS).(bool)
	return v
}

// StripUpstreamCORSHeaders removes upstream CORS response headers so CSAR can
// remain the sole CORS authority for routes with x-csar-cors configured.
func StripUpstreamCORSHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			delete(h, k)
		}
	}
}

// TLSConfig configures outbound TLS for the reverse proxy.
type TLSConfig struct {
	ServerName string

	// InsecureSkipVerify disables certificate verification (dev only!).
	InsecureSkipVerify bool

	// CAFile is the path to a custom CA bundle PEM.
	CAFile string

	// CertFile + KeyFile enable mTLS to the upstream.
	CertFile string
	KeyFile  string
}

// ReverseProxy handles forwarding requests to a single upstream service.
type ReverseProxy struct {
	target   *url.URL
	proxy    *httputil.ReverseProxy
	pathMode string // "replace" (default) or "append"
}

// Option configures the ReverseProxy.
type Option func(*options)

type options struct {
	tls            *TLSConfig
	transport      http.RoundTripper
	ssrfProtection *SSRFProtection
	pathMode       string
}

// TransportConfig configures outbound HTTP connection pool behavior.
type TransportConfig struct {
	MaxIdleConns          int
	MaxIdleConnsPerHost   int
	MaxConnsPerHost       int
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	IdleConnTimeout       time.Duration
	ExpectContinueTimeout time.Duration
}

// WithTLS configures outbound TLS for this proxy.
func WithTLS(cfg *TLSConfig) Option {
	return func(o *options) { o.tls = cfg }
}

// WithTransport overrides the HTTP transport (mainly for testing).
func WithTransport(rt http.RoundTripper) Option {
	return func(o *options) { o.transport = rt }
}

// WithSSRFProtection enables SSRF protection on the proxy's outbound connections.
func WithSSRFProtection(p *SSRFProtection) Option {
	return func(o *options) { o.ssrfProtection = p }
}

// WithPathMode sets the path handling mode for the proxy director.
// "replace" (default): target_url path replaces the incoming request path entirely.
// "append": incoming request path is appended to target_url path.
func WithPathMode(mode string) Option {
	return func(o *options) { o.pathMode = mode }
}

// BuildTransport constructs the outbound HTTP transport used for proxying and
// active health checks. It applies TLS and SSRF settings when configured.
func BuildTransport(tlsCfg *TLSConfig, ssrf *SSRFProtection) (http.RoundTripper, error) {
	return BuildTransportWithConfig(tlsCfg, ssrf, TransportConfig{})
}

// BuildTransportWithConfig constructs an explicit outbound transport. It never
// returns nil, so proxy paths do not silently fall back to http.DefaultTransport.
func BuildTransportWithConfig(tlsCfg *TLSConfig, ssrf *SSRFProtection, cfg TransportConfig) (*http.Transport, error) {
	tlsConfig, err := buildClientTLSConfig(tlsCfg)
	if err != nil {
		return nil, err
	}
	cfg = applyTransportDefaults(cfg)
	return &http.Transport{
		DialContext:           safeDialContextWithTimeout(ssrf, cfg.DialTimeout),
		TLSClientConfig:       tlsConfig,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxIdleConnsPerHost:   cfg.MaxIdleConnsPerHost,
		MaxConnsPerHost:       cfg.MaxConnsPerHost,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		ExpectContinueTimeout: cfg.ExpectContinueTimeout,
	}, nil
}

// New creates a new ReverseProxy for the given target URL.
func New(targetURL string, opts ...Option) (*ReverseProxy, error) {
	target, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("invalid target URL %q: %w", targetURL, err)
	}

	o := &options{}
	for _, opt := range opts {
		opt(o)
	}

	rp := &ReverseProxy{
		target:   target,
		pathMode: o.pathMode,
	}

	proxy := &httputil.ReverseProxy{
		Director:       rp.director,
		ModifyResponse: rp.modifyResponse,
		ErrorHandler:   rp.errorHandler,
	}

	// Configure transport
	switch {
	case o.transport != nil:
		proxy.Transport = o.transport
	default:
		transport, err := BuildTransport(o.tls, o.ssrfProtection)
		if err != nil {
			return nil, fmt.Errorf("building transport for %q: %w", targetURL, err)
		}
		proxy.Transport = transport
	}

	rp.proxy = proxy
	return rp, nil
}

// ServeHTTP forwards the request to the upstream target.
func (rp *ReverseProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer stripReservedHeaders(w.Header())
	for _, key := range protocolHeaderKeys {
		if value, ok := r.Context().Value(key).(string); ok && value != "" {
			w.Header().Del(key.name)
		}
	}
	rp.proxy.ServeHTTP(w, r)
}

// director rewrites the request to point to the upstream target.
//
// Path modes:
//   - "replace" (default): target_url path replaces the incoming request path
//     entirely. Use when target_url contains the full upstream API path.
//   - "append": incoming request path is appended to the target base path.
//     Use when target_url is a base prefix (e.g. "https://api.example.com/v2").
func (rp *ReverseProxy) director(req *http.Request) {
	stripReservedHeaders(req.Header)
	stripReservedHeaders(req.Trailer)
	if req.Body != nil && req.Body != http.NoBody {
		req.Body = &auditTrailerBody{ReadCloser: req.Body, strip: func() { stripReservedHeaders(req.Trailer) }}
	}
	req.URL.Scheme = rp.target.Scheme
	req.URL.Host = rp.target.Host
	req.Host = rp.target.Host

	if rp.pathMode == "append" {
		// Append mode: join target base path + incoming request path.
		req.URL.Path = joinPaths(rp.target.Path, req.URL.Path)
	} else {
		// Replace mode (default): target path IS the upstream path.
		req.URL.Path = rp.target.Path
	}
	req.URL.RawPath = "" // reset encoded path

	// Merge query parameters.
	if rp.target.RawQuery == "" || req.URL.RawQuery == "" {
		req.URL.RawQuery = rp.target.RawQuery + req.URL.RawQuery
	} else {
		req.URL.RawQuery = rp.target.RawQuery + "&" + req.URL.RawQuery
	}

	// Remove hop-by-hop headers
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header.Set("User-Agent", "")
	}
}

// joinPaths joins a base path and a request path with a single slash separator.
// Ensures no double slashes and handles empty base gracefully.
func joinPaths(base, reqPath string) string {
	if base == "" || base == "/" {
		return reqPath
	}
	if reqPath == "" || reqPath == "/" {
		return base
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(reqPath, "/")
}

// modifyResponse re-injects CSAR backpressure headers into the upstream
// response. The values were stashed in the request context by the router
// (via WithCSARHeaders) before the proxy ran.
func (rp *ReverseProxy) modifyResponse(resp *http.Response) error {
	observeResponse(resp.Request.Context(), resp.StatusCode)
	observeResponseHeaders(resp.Request.Context(), resp.Header)
	stripReservedHeaders(resp.Header)
	stripReservedHeaders(resp.Trailer)
	// Preserve the ReadWriteCloser required for HTTP upgrades.
	if resp.Body != nil && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body = &auditTrailerBody{ReadCloser: resp.Body, strip: func() { stripReservedHeaders(resp.Trailer) }}
	}
	ctx := resp.Request.Context()
	if ShouldStripUpstreamCORS(ctx) {
		StripUpstreamCORSHeaders(resp.Header)
	}
	applyProtocolHeaders(resp.Header, ctx)
	return nil
}

// errorHandler handles errors from the upstream.
func (rp *ReverseProxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	applyProtocolHeaders(w.Header(), r.Context())
	observeResponse(r.Context(), 0)
	observeResponseHeaders(r.Context(), nil)
	requestID := r.Header.Get("X-Request-ID")
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(r.Context().Err(), context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()) {
		apierror.New(apierror.CodeUpstreamError, http.StatusGatewayTimeout,
			"upstream timeout").WithDetail(err.Error()).
			WithRequestID(requestID).Write(w)
		return
	}
	apierror.New(apierror.CodeUpstreamError, http.StatusBadGateway,
		"upstream error").WithDetail(err.Error()).
		WithRequestID(requestID).Write(w)
}

// Target returns the upstream target URL.
func (rp *ReverseProxy) Target() *url.URL {
	return rp.target
}

func applyTransportDefaults(cfg TransportConfig) TransportConfig {
	if cfg.MaxIdleConns == 0 {
		cfg.MaxIdleConns = 100
	}
	if cfg.MaxIdleConnsPerHost == 0 {
		cfg.MaxIdleConnsPerHost = 20
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 30 * time.Second
	}
	if cfg.TLSHandshakeTimeout == 0 {
		cfg.TLSHandshakeTimeout = 10 * time.Second
	}
	if cfg.IdleConnTimeout == 0 {
		cfg.IdleConnTimeout = 90 * time.Second
	}
	if cfg.ExpectContinueTimeout == 0 {
		cfg.ExpectContinueTimeout = 1 * time.Second
	}
	return cfg
}

func buildClientTLSConfig(cfg *TLSConfig) (*tls.Config, error) {
	if cfg == nil {
		return nil, nil
	}
	tlsCfg := &tls.Config{
		ServerName:         cfg.ServerName,
		InsecureSkipVerify: cfg.InsecureSkipVerify, // #nosec G402 -- Operator opt-out; prod validation rejects it when forbid_insecure_in_prod is enabled.
	}

	// Custom CA bundle
	if cfg.CAFile != "" {
		caCert, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading CA file %q: %w", cfg.CAFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("CA file %q contains no valid certificates", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}

	// Client certificate for mTLS
	if cfg.CertFile != "" && cfg.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("loading client cert %q / key %q: %w", cfg.CertFile, cfg.KeyFile, err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	return tlsCfg, nil
}

// buildTLSTransport creates an http.Transport with custom TLS configuration.
func buildTLSTransport(cfg *TLSConfig, ssrf *SSRFProtection) (*http.Transport, error) {
	return BuildTransportWithConfig(cfg, ssrf, TransportConfig{})
}
