package coordinator

import (
	"context"
	"log/slog"
	"math"
	"sort"
	"sync"
	"time"

	configv1 "github.com/ledatu/csar-proto/csar/config/v1"
	throttlev1 "github.com/ledatu/csar-proto/csar/throttle/v1"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/configsource"
	"github.com/ledatu/csar/internal/statestore"
	csarv1 "github.com/ledatu/csar/proto/csar/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

// Coordinator is the gRPC control plane server.
// It manages configuration distribution, secret delivery, and quota allocation.
type Coordinator struct {
	csarv1.UnimplementedCoordinatorServiceServer

	store  statestore.StateStore
	logger *slog.Logger

	mu          sync.RWMutex
	subscribers map[string]*subscriber // routerID -> subscriber
	version     uint64

	// invalidationOutbox is a ring buffer of recent token invalidation events.
	// On router reconnect, missed events (version > last_seen_version) are replayed.
	invalidationOutbox *InvalidationOutbox

	// topLevelConfig is the last complete source config; nil uses store-only mode.
	topLevelConfig  *config.Config
	restartSnapshot config.RestartRequiredSnapshot

	snapshotDebounce time.Duration
	drainOnce        sync.Once
	draining         chan struct{}
}

// DefaultSnapshotDebounce is how long the coordinator waits for route changes
// to settle before pushing one config snapshot to routers.
const DefaultSnapshotDebounce = time.Second

// maxSnapshotDebounceFactor caps the wait at this many debounce periods so a
// steady stream of route changes still reaches routers.
const maxSnapshotDebounceFactor = 5

// InvalidationOutbox is a bounded ring buffer of token invalidation events
// for durable replay on router reconnect.
type InvalidationOutbox struct {
	mu      sync.RWMutex
	entries []invalidationEntry
	size    int
	head    int // next write position
}

type invalidationEntry struct {
	version   uint64
	tokenRefs []string
}

// NewInvalidationOutbox creates an outbox with the given capacity.
func NewInvalidationOutbox(size int) *InvalidationOutbox {
	if size < 100 {
		size = 100
	}
	return &InvalidationOutbox{
		entries: make([]invalidationEntry, size),
		size:    size,
	}
}

// Append records an invalidation event.
func (o *InvalidationOutbox) Append(version uint64, tokenRefs []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.entries[o.head] = invalidationEntry{version: version, tokenRefs: tokenRefs}
	o.head = (o.head + 1) % o.size
}

// ReplaySince returns all invalidation events with version > sinceVersion,
// ordered from oldest to newest.
func (o *InvalidationOutbox) ReplaySince(sinceVersion uint64) []invalidationEntry {
	o.mu.RLock()
	defer o.mu.RUnlock()

	var result []invalidationEntry
	for i := 0; i < o.size; i++ {
		idx := (o.head + i) % o.size
		e := o.entries[idx]
		if e.version > sinceVersion && e.version != 0 {
			result = append(result, e)
		}
	}
	return result
}

// subscriber tracks a connected router and its gRPC stream.
type subscriber struct {
	routerID      string
	address       string
	stream        csarv1.CoordinatorService_SubscribeServer
	metadata      map[string]string
	configChanged chan struct{}
}

// New creates a new Coordinator with the given state store.
func New(store statestore.StateStore, logger *slog.Logger) *Coordinator {
	return &Coordinator{
		store:              store,
		logger:             logger,
		subscribers:        make(map[string]*subscriber),
		invalidationOutbox: NewInvalidationOutbox(1000),
		draining:           make(chan struct{}),
	}
}

// Drain ends long-lived subscriptions before the gRPC server is stopped.
// New subscriptions fail with Unavailable so routers reconnect to a healthy peer.
// It is safe to call more than once. Other RPCs are drained by the gRPC server.
func (c *Coordinator) Drain() {
	c.drainOnce.Do(func() { close(c.draining) })
}

// SetInvalidationBufferSize replaces the outbox with a new one of the given size.
// Must be called before any subscribers connect.
func (c *Coordinator) SetInvalidationBufferSize(size int) {
	c.invalidationOutbox = NewInvalidationOutbox(size)
}

// SetSnapshotDebounce sets how long route changes must be quiet before a
// snapshot is pushed; 0 pushes one snapshot per route change.
// Must be called before any subscribers connect.
func (c *Coordinator) SetSnapshotDebounce(d time.Duration) {
	c.snapshotDebounce = d
}

// SetTopLevelConfig publishes a complete, successfully applied source config.
// Routes and policies must come from the same commit, even while route-store
// writes are in progress. The caller must not mutate cfg after publication.
func (c *Coordinator) SetTopLevelConfig(cfg *config.Config) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, field := range c.restartSnapshot.Changes(cfg) {
		c.logger.Warn("configuration field changed; restart routers to apply", "field", field)
	}
	c.restartSnapshot = config.SnapshotRestartRequired(cfg)
	c.topLevelConfig = cfg
	for _, sub := range c.subscribers {
		select {
		case sub.configChanged <- struct{}{}:
		default:
		}
	}
}

// Subscribe implements the gRPC Subscribe stream.
// When a router connects, it registers, receives the current config snapshot,
// and then receives updates as they occur.
func (c *Coordinator) Subscribe(req *csarv1.SubscribeRequest, stream csarv1.CoordinatorService_SubscribeServer) error {
	select {
	case <-c.draining:
		return status.Error(codes.Unavailable, "coordinator is draining")
	default:
	}
	if req.RouterId == "" {
		return status.Error(codes.InvalidArgument, "router_id is required")
	}

	c.logger.Info("router subscribing",
		"router_id", req.RouterId,
		"router_address", req.RouterAddress,
	)

	err := c.store.RegisterRouter(stream.Context(), statestore.RouterInfo{
		ID:            req.RouterId,
		Address:       req.RouterAddress,
		LastHeartbeat: time.Now(),
		Healthy:       true,
		Metadata:      req.Metadata,
	})
	if err != nil {
		return status.Errorf(codes.Internal, "failed to register router: %v", err)
	}

	sub := &subscriber{
		routerID:      req.RouterId,
		address:       req.RouterAddress,
		stream:        stream,
		metadata:      req.Metadata,
		configChanged: make(chan struct{}, 1),
	}

	c.mu.Lock()
	c.subscribers[req.RouterId] = sub
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.subscribers, req.RouterId)
		c.mu.Unlock()

		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if err := c.store.UnregisterRouter(cleanupCtx, req.RouterId); err != nil {
			c.logger.Warn("router disconnect cleanup failed", "router_id", req.RouterId, "error", err)
		}
		c.logger.Info("router disconnected", "router_id", req.RouterId)

		c.redistributeQuotas()
	}()

	if err := c.sendFullConfigSnapshot(stream, req.Metadata); err != nil {
		return err
	}

	if err := c.sendQuotaAssignment(req.RouterId, stream); err != nil {
		return err
	}

	if req.LastSeenVersion > 0 {
		missed := c.invalidationOutbox.ReplaySince(req.LastSeenVersion)
		for _, entry := range missed {
			msg := &csarv1.ConfigUpdate{
				Version: entry.version,
				Update: &csarv1.ConfigUpdate_TokenInvalidation{
					TokenInvalidation: &csarv1.TokenInvalidation{
						TokenRefs:           entry.tokenRefs,
						InvalidationVersion: entry.version,
					},
				},
			}
			if err := stream.Send(msg); err != nil {
				c.logger.Error("failed to replay invalidation",
					"router_id", req.RouterId,
					"version", entry.version,
					"error", err,
				)
				return err
			}
		}
		if len(missed) > 0 {
			c.logger.Info("replayed missed invalidations",
				"router_id", req.RouterId,
				"last_seen_version", req.LastSeenVersion,
				"replayed", len(missed),
			)
		}
	}

	c.redistributeQuotas()

	watchCtx, watchCancel := context.WithCancel(stream.Context())
	defer watchCancel()

	routeCh, err := c.store.WatchRoutes(watchCtx)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to watch routes: %v", err)
	}

	for {
		select {
		case <-c.draining:
			return nil
		case <-stream.Context().Done():
			return nil
		case _, ok := <-routeCh:
			if !ok {
				return nil
			}
		case <-sub.configChanged:
		}
		if !c.waitForQuietRoutes(stream.Context(), routeCh, sub.configChanged) {
			return nil
		}
		if err := c.sendFullConfigSnapshot(stream, req.Metadata); err != nil {
			c.logger.Error("failed to send config update",
				"router_id", req.RouterId,
				"error", err,
			)
			return err
		}
	}
}

// waitForQuietRoutes coalesces route and top-level policy events into one
// snapshot per publish. It reports false when the stream or watch has ended.
func (c *Coordinator) waitForQuietRoutes(ctx context.Context, routeCh <-chan []statestore.RouteEntry, configChanged <-chan struct{}) bool {
	if c.snapshotDebounce <= 0 {
		return true
	}
	quiet := time.NewTimer(c.snapshotDebounce)
	defer quiet.Stop()
	limit := time.NewTimer(maxSnapshotDebounceFactor * c.snapshotDebounce)
	defer limit.Stop()
	for {
		select {
		case <-c.draining:
			return false
		case <-ctx.Done():
			return false
		case _, ok := <-routeCh:
			if !ok {
				return false
			}
			quiet.Reset(c.snapshotDebounce)
		case <-configChanged:
			quiet.Reset(c.snapshotDebounce)
		case <-quiet.C:
			return true
		case <-limit.C:
			return true
		}
	}
}

// ReportHealth handles health reports from routers.
func (c *Coordinator) ReportHealth(ctx context.Context, req *csarv1.HealthReport) (*csarv1.HealthAck, error) {
	if req.RouterId == "" {
		return nil, status.Error(codes.InvalidArgument, "router_id is required")
	}

	c.logger.Debug("health report",
		"router_id", req.RouterId,
		"healthy", req.Healthy,
	)

	err := c.store.RegisterRouter(ctx, statestore.RouterInfo{
		ID:            req.RouterId,
		LastHeartbeat: time.Now(),
		Healthy:       req.Healthy,
	})
	if err != nil {
		c.logger.Warn("failed to update router health",
			"router_id", req.RouterId,
			"error", err,
		)
	}

	return &csarv1.HealthAck{Acknowledged: true}, nil
}

// BroadcastTokenInvalidation pushes a token invalidation event to all
// connected routers. Call this when tokens are rotated in etcd (audit §1.2).
func (c *Coordinator) BroadcastTokenInvalidation(tokenRefs []string) {
	c.mu.Lock()
	c.version++
	version := c.version
	subs := make([]*subscriber, 0, len(c.subscribers))
	for _, s := range c.subscribers {
		subs = append(subs, s)
	}
	c.mu.Unlock()

	c.invalidationOutbox.Append(version, tokenRefs)

	msg := &csarv1.ConfigUpdate{
		Version: version,
		Update: &csarv1.ConfigUpdate_TokenInvalidation{
			TokenInvalidation: &csarv1.TokenInvalidation{
				TokenRefs:           tokenRefs,
				InvalidationVersion: version,
			},
		},
	}

	for _, sub := range subs {
		if err := sub.stream.Send(msg); err != nil {
			c.logger.Error("failed to send token invalidation",
				"router_id", sub.routerID,
				"error", err,
			)
		} else {
			c.logger.Info("sent token invalidation",
				"router_id", sub.routerID,
				"token_refs", tokenRefs,
			)
		}
	}
}

// sendFullConfigSnapshot sends routes plus top-level policies to a subscriber.
func (c *Coordinator) sendFullConfigSnapshot(stream csarv1.CoordinatorService_SubscribeServer, metadata map[string]string) error {
	routes, cfg, err := c.routesAndConfig(stream.Context())
	if err != nil {
		return status.Errorf(codes.Internal, "failed to get routes: %v", err)
	}

	protoRoutes := make([]*csarv1.RouteConfig, 0, len(routes))
	for i := range routes {
		if routes[i].Route.Backend.TLSServerName != "" && metadata[config.BackendTLSNameCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support backend TLS server names")
		}
		if traffic := routes[i].Route.Traffic; traffic != nil && traffic.Selection != nil && metadata[config.TrafficSelectorCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support traffic selectors")
		}
		if traffic := routes[i].Route.Traffic; traffic != nil && len(traffic.Quotas) > 0 && metadata[config.RequestQuotaCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support request quota policies")
		}
		if routes[i].Route.UsageBudget != nil && metadata[config.UsageBudgetCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support usage budget policies")
		}
		if cfg.AuthValidateNeedsAccountScopeAnyOf(routes[i].Route.AuthValidate) && metadata[config.AccountScopeAnyOfCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support account scope alternatives")
		}
		if cfg.AuthValidateNeedsDelegationV2(routes[i].Route.AuthValidate) && metadata[config.DelegationV2Capability] != "2" {
			return status.Error(codes.FailedPrecondition, "router does not support v2 delegation policies")
		}
		if cfg.AuthValidateNeedsAccessResource(routes[i].Route.AuthValidate) && metadata[config.AccessResourceCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support direct access resource policies")
		}
		if routes[i].Route.OriginBinding == "account" && metadata[config.AccountOriginCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support account origin policies")
		}
		if routes[i].Route.AuditRelease && metadata[config.AuditReleaseCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support audit release policies")
		}
		if capture := routes[i].Route.AuditCapture; capture != nil && capture.Response == "summary" && metadata[config.AuditSummaryCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support operation audit summaries")
		}
		if routes[i].Route.ResponseCompression != nil && metadata[config.ResponseCompressionCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support response compression policies")
		}
		if routes[i].Route.OriginReceiver != "" && metadata[config.OriginPolicyCapability] != "1" {
			return status.Error(codes.FailedPrecondition, "router does not support origin receiver policies")
		}
		protoRoutes = append(protoRoutes, routeEntryToProto(&routes[i]))
	}

	snapshot := &csarv1.FullConfigSnapshot{Routes: protoRoutes, OriginPolicyVersion: config.OriginPolicyVersion, PolicyVersions: config.PolicyCapabilities()}

	if cfg != nil {
		snapshot.SsrfProtection = ssrfProtectionToProto(cfg.SSRF)
		prefix := ""
		if cfg.Redis != nil {
			prefix = cfg.Redis.KeyPrefix
		}
		snapshot.RedisKeyPrefix = proto.String(prefix)
		snapshot.CircuitBreakers = circuitBreakersToProto(cfg.CircuitBreakers)
		snapshot.SecurityProfiles = securityProfilesToProto(cfg.SecurityProfiles)
		snapshot.ThrottlingPolicies = throttlingPoliciesToProto(cfg.ThrottlingPolicies)
		snapshot.CorsPolicies = corsPoliciesMapToProto(cfg.CORSPolicies)
		snapshot.RetryPolicies = retryPoliciesMapToProto(cfg.RetryPolicies)
		snapshot.RedactPolicies = redactPoliciesMapToProto(cfg.RedactPolicies)
		snapshot.AuditCapturePolicies = auditCapturePoliciesMapToProto(cfg.AuditCapturePolicies)
		snapshot.AuthValidatePolicies = authValidatePoliciesMapToProto(cfg.AuthValidatePolicies)
		snapshot.AuthzPolicies = authzPoliciesMapToProto(cfg.AuthzPolicies)
		snapshot.BackendTlsPolicies = backendTLSPoliciesToProto(cfg.BackendTLSPolicies)
		snapshot.BackendPools = backendPoolsToProto(cfg.BackendPools)
		snapshot.CachePolicies = cachePoliciesMapToProto(cfg.CachePolicies)
		snapshot.CacheInvalidationPolicies = cacheInvalidationPoliciesMapToProto(cfg.CacheInvalidationPolicies)

		if cfg.GlobalThrottle != nil {
			snapshot.GlobalThrottle = &csarv1.GlobalThrottleProto{
				Rps:     cfg.GlobalThrottle.RPS,
				Burst:   safeInt32(cfg.GlobalThrottle.Burst),
				MaxWait: durationpb.New(cfg.GlobalThrottle.MaxWait.Duration),
			}
		}
		if cfg.DebugHeaders != nil {
			snapshot.DebugHeaders = debugHeadersToProto(cfg.DebugHeaders)
		}
		if cfg.AccessControl != nil {
			snapshot.GlobalAccessControl = accessControlToProto(cfg.AccessControl)
		}
	}

	c.mu.Lock()
	c.version++
	version := c.version
	c.mu.Unlock()

	return stream.Send(&csarv1.ConfigUpdate{
		Version: version,
		Update: &csarv1.ConfigUpdate_FullConfigSnapshot{
			FullConfigSnapshot: snapshot,
		},
	})
}

func (c *Coordinator) routesAndConfig(ctx context.Context) ([]statestore.RouteEntry, *config.Config, error) {
	c.mu.RLock()
	cfg := c.topLevelConfig
	c.mu.RUnlock()
	var routes []statestore.RouteEntry
	if cfg != nil {
		entries := configsource.ConfigToRouteEntries(cfg)
		routes = make([]statestore.RouteEntry, 0, len(entries))
		for key := range entries {
			routes = append(routes, entries[key])
		}
	} else {
		var err error
		routes, err = c.store.GetRoutes(ctx)
		if err != nil {
			return nil, nil, err
		}
	}
	// Repeated routes participate in the router's snapshot checksum.
	sort.Slice(routes, func(i, j int) bool { return routes[i].ID < routes[j].ID })
	return routes, cfg, nil
}

func ssrfProtectionToProto(cfg *config.SSRFConfig) *csarv1.SSRFProtectionProto {
	if cfg == nil {
		cfg = &config.SSRFConfig{}
	}
	return &csarv1.SSRFProtectionProto{
		BlockPrivate:         proto.Bool(cfg.IsBlockPrivate()),
		BlockLoopback:        proto.Bool(cfg.IsBlockLoopback()),
		BlockLinkLocal:       proto.Bool(cfg.IsBlockLinkLocal()),
		BlockMetadata:        proto.Bool(cfg.IsBlockMetadata()),
		AllowedInternalHosts: append([]string(nil), cfg.AllowedInternalHosts...),
	}
}

// sendQuotaAssignment sends the current quota allocation to a specific router.
func (c *Coordinator) sendQuotaAssignment(_ string, stream csarv1.CoordinatorService_SubscribeServer) error {
	routes, _, err := c.routesAndConfig(stream.Context())
	if err != nil {
		return status.Errorf(codes.Internal, "failed to get routes: %v", err)
	}

	routers, err := c.store.ListRouters(stream.Context())
	if err != nil {
		return status.Errorf(codes.Internal, "failed to list routers: %v", err)
	}

	activeRouters := 0
	for _, r := range routers {
		if r.Healthy {
			activeRouters++
		}
	}
	if activeRouters == 0 {
		activeRouters = 1
	}

	quotas := make(map[string]*csarv1.RouteQuota)
	for i := range routes {
		if routes[i].Route.Traffic != nil && routes[i].Route.Traffic.Backend != "redis" {
			burst := routes[i].Route.Traffic.Burst / activeRouters
			if burst > math.MaxInt32 {
				burst = math.MaxInt32
			}
			quotas[routes[i].ID] = &csarv1.RouteQuota{
				Rps:   routes[i].Route.Traffic.RPS / float64(activeRouters),
				Burst: safeInt32(burst),
			}
			if quotas[routes[i].ID].Burst < 1 {
				quotas[routes[i].ID].Burst = 1
			}
		}
	}

	c.mu.Lock()
	c.version++
	version := c.version
	c.mu.Unlock()

	return stream.Send(&csarv1.ConfigUpdate{
		Version: version,
		Update: &csarv1.ConfigUpdate_QuotaAssignment{
			QuotaAssignment: &csarv1.QuotaAssignment{
				Quotas: quotas,
			},
		},
	})
}

// redistributeQuotas recalculates and sends quota assignments to all connected routers.
func (c *Coordinator) redistributeQuotas() {
	c.mu.RLock()
	subs := make([]*subscriber, 0, len(c.subscribers))
	for _, s := range c.subscribers {
		subs = append(subs, s)
	}
	c.mu.RUnlock()

	for _, sub := range subs {
		if err := c.sendQuotaAssignment(sub.routerID, sub.stream); err != nil {
			c.logger.Warn("failed to redistribute quota",
				"router_id", sub.routerID,
				"error", err,
			)
		}
	}
}

// SubscriberCount returns the number of connected routers.
func (c *Coordinator) SubscriberCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.subscribers)
}

// safeInt32 converts an int to int32, clamping to math.MaxInt32 on overflow.
func safeInt32(v int) int32 {
	if v > math.MaxInt32 {
		return math.MaxInt32
	}
	if v < math.MinInt32 {
		return math.MinInt32
	}
	return int32(v) //nolint:gosec // overflow guarded by clamp above
}

// ---------------------------------------------------------------------------
// Config → Proto converters
// ---------------------------------------------------------------------------

func routeEntryToProto(r *statestore.RouteEntry) *csarv1.RouteConfig {
	rc := &csarv1.RouteConfig{
		RouteId:        r.ID,
		Path:           r.Path,
		Method:         r.Method,
		TargetUrl:      r.Route.Backend.TargetURL,
		OriginReceiver: r.Route.OriginReceiver, OriginBinding: proto.String(r.Route.OriginBinding),
		AuditRelease: r.Route.AuditRelease,
	}

	if r.Route.Resilience != nil {
		rc.ResilienceProfile = r.Route.Resilience.CircuitBreaker
	}

	rc.Backend = backendToProto(&r.Route.Backend)
	if budget := r.Route.UsageBudget; budget != nil {
		rc.UsageBudgetName = budget.Name
		rc.UsageBudgetWindow = durationpb.New(budget.Window.Duration)
		rc.UsageBudgetCaller = budget.Caller
		rc.UsageBudgetOwner = budget.Owner
		rc.UsageBudgetOwnerSeller = budget.OwnerSeller
		rc.UsageBudgetFleet = budget.Fleet
	}

	if len(r.Route.Security) > 0 {
		rc.Securities = make([]*csarv1.SecurityConfigProto, 0, len(r.Route.Security))
		for i := range r.Route.Security {
			rc.Securities = append(rc.Securities, securityToProto(&r.Route.Security[i]))
		}
		rc.Security = rc.Securities[0]
	}

	if r.Route.Traffic != nil {
		rc.TrafficConfig = trafficToProto(r.Route.Traffic)
		rc.Traffic = rc.TrafficConfig
	}

	if r.Route.Retry != nil {
		rc.Retry = retryToProto(r.Route.Retry)
	}
	if r.Route.Redact != nil {
		rc.Redact = redactToProto(r.Route.Redact)
	}
	if r.Route.CORS != nil {
		rc.Cors = corsToProto(r.Route.CORS)
	}
	if r.Route.Tenant != nil {
		rc.Tenant = tenantToProto(r.Route.Tenant)
	}
	if r.Route.Cache != nil {
		rc.Cache = cacheToProto(r.Route.Cache)
	}
	if r.Route.AuthValidate != nil {
		rc.AuthValidate = authValidateToProto(r.Route.AuthValidate)
	}
	if r.Route.Access != nil {
		rc.Access = accessControlToProto(r.Route.Access)
	}
	if r.Route.Resilience != nil {
		rc.Resilience = &csarv1.ResilienceConfigProto{
			CircuitBreaker: r.Route.Resilience.CircuitBreaker,
		}
	}
	if len(r.Route.Headers) > 0 {
		rc.Headers = r.Route.Headers
	}
	rc.MaxResponseSize = r.Route.MaxResponseSize
	if p := r.Route.ResponseCompression; p != nil {
		rc.ResponseCompression = &configv1.ResponseCompression{Mode: p.Mode, MinBytes: p.MinBytes}
	}
	if r.Route.Protocol != nil {
		rc.Protocol = protocolToProto(r.Route.Protocol)
	}
	if r.Route.Authz != nil {
		rc.Authz = authzToProto(r.Route.Authz)
	}

	if r.Route.Audit != nil {
		rc.AuditSet = true
		rc.AuditMode = string(*r.Route.Audit)
		rc.Audit = *r.Route.Audit == config.AuditModeAll
	}
	if r.Route.AuditCapture != nil {
		rc.AuditCapture = auditCaptureToProto(r.Route.AuditCapture)
	}
	if r.Route.CacheInvalidate != nil {
		rc.CacheInvalidate = cacheInvalidationToProto(r.Route.CacheInvalidate)
	}

	return rc
}

func backendToProto(b *config.BackendConfig) *csarv1.BackendConfigProto {
	pb := &csarv1.BackendConfigProto{
		TlsServerName: b.TLSServerName,
		TargetUrl:     b.TargetURL,
		Targets:       b.Targets,
		LoadBalancer:  b.LoadBalancer,
		PathRewrite:   b.PathRewrite,
		PathMode:      b.PathMode,
		Pool:          b.Pool,
		Timeout:       durationpb.New(b.Timeout.Duration),
	}
	if b.HealthCheck != nil {
		pb.HealthCheck = &csarv1.HealthCheckConfigProto{
			Enabled:            b.HealthCheck.Enabled,
			Mode:               b.HealthCheck.Mode,
			Path:               b.HealthCheck.Path,
			Interval:           durationpb.New(b.HealthCheck.Interval.Duration),
			Timeout:            durationpb.New(b.HealthCheck.Timeout.Duration),
			UnhealthyThreshold: safeInt32(b.HealthCheck.UnhealthyThreshold),
			HealthyThreshold:   safeInt32(b.HealthCheck.HealthyThreshold),
		}
	}
	if b.TLS != nil {
		pb.Tls = &csarv1.BackendTLSConfigProto{
			InsecureSkipVerify: b.TLS.InsecureSkipVerify,
			CaFile:             b.TLS.CAFile,
			CertFile:           b.TLS.CertFile,
			KeyFile:            b.TLS.KeyFile,
		}
	}
	return pb
}

func securityToProto(s *config.SecurityConfig) *csarv1.SecurityConfigProto {
	pb := &csarv1.SecurityConfigProto{
		Profile:      s.Profile,
		KmsKeyId:     s.KMSKeyID,
		TokenRef:     s.TokenRef,
		TokenVersion: s.TokenVersion,
		InjectHeader: s.InjectHeader,
		InjectFormat: s.InjectFormat,
		OnKmsError:   s.OnKMSError,
	}
	if s.StripTokenParams != nil {
		pb.StripTokenParams = *s.StripTokenParams
		pb.StripTokenParamsSet = true
	}
	return pb
}

func trafficToProto(t *config.TrafficConfig) *csarv1.TrafficConfigProto {
	pb := &csarv1.TrafficConfigProto{
		Use:             t.Use,
		Rps:             t.RPS,
		Burst:           safeInt32(t.Burst),
		MaxWait:         durationpb.New(t.MaxWait.Duration),
		Backend:         t.Backend,
		Key:             t.Key,
		ExcludeIps:      t.ExcludeIPs,
		ClientLimitMode: t.ClientLimitMode,
		Quotas:          quotasToProto(t.Quotas),
	}
	if sel := t.Selection; sel != nil {
		s := sel.Selector
		a := s.Attribute
		pb.Selection = &csarv1.TrafficSelectionProto{Scope: s.Scope, RequirePath: s.RequirePath, Source: a.Source, Name: a.Name, Subject: a.Subject, MaxAge: durationpb.New(a.MaxAge.Duration), DefaultProfile: s.Default, Limits: map[string]*csarv1.TrafficLimitsProto{}}
		for _, r := range s.Rules {
			pb.Selection.Rules = append(pb.Selection.Rules, &csarv1.TrafficRuleProto{Priority: safeInt32(r.Priority), ScopeIn: r.When.ScopeIn, ValueIn: r.When.ValueIn, Profile: r.Profile})
		}
		for key, limits := range sel.Limits {
			v := &csarv1.TrafficLimitsProto{}
			for _, n := range limits {
				v.Requests = append(v.Requests, safeInt32(n))
			}
			pb.Selection.Limits[key] = v
		}
	}
	if len(t.VIPOverrides) > 0 {
		pb.VipOverrides = make([]*csarv1.VIPOverrideProto, 0, len(t.VIPOverrides))
		for _, v := range t.VIPOverrides {
			pb.VipOverrides = append(pb.VipOverrides, &csarv1.VIPOverrideProto{
				Header: v.Header,
				Values: v.Values,
			})
		}
	}
	if t.AdaptiveBackpressure != nil {
		pb.AdaptiveBackpressure = &csarv1.AdaptiveBackpressureProto{
			Enabled:        t.AdaptiveBackpressure.Enabled,
			RespectHeaders: t.AdaptiveBackpressure.RespectHeaders,
			SuspendBucket:  t.AdaptiveBackpressure.SuspendBucket,
			MaxBodyBuffer:  t.AdaptiveBackpressure.MaxBodyBuffer,
		}
	}
	return pb
}

func retryToProto(r *config.RetryConfig) *csarv1.RetryConfigProto {
	// Older routers interpret zero as three attempts. Send an explicit one
	// so an omitted retry budget remains disabled during mixed-version rollout.
	attempts := r.MaxAttempts
	if attempts == 0 {
		attempts = 1
	}
	pb := &csarv1.RetryConfigProto{
		Use:             r.Use,
		MaxAttempts:     safeInt32(attempts),
		Backoff:         durationpb.New(r.Backoff.Duration),
		MaxBackoff:      durationpb.New(r.MaxBackoff.Duration),
		AutoRetry_429:   r.AutoRetry429,
		MaxInternalWait: durationpb.New(r.MaxInternalWait.Duration),
	}
	if len(r.RetryableStatusCodes) > 0 {
		pb.RetryableStatusCodes = make([]int32, len(r.RetryableStatusCodes))
		for i, code := range r.RetryableStatusCodes {
			pb.RetryableStatusCodes[i] = safeInt32(code)
		}
	}
	pb.RetryableMethods = r.RetryableMethods
	return pb
}

func redactToProto(r *config.RedactConfig) *csarv1.RedactConfigProto {
	pb := &csarv1.RedactConfigProto{
		Use:    r.Use,
		Fields: r.Fields,
		Mask:   r.Mask,
	}
	if r.Enabled != nil {
		pb.Enabled = *r.Enabled
		pb.EnabledSet = true
	}
	return pb
}

func auditCaptureToProto(ac *config.AuditCaptureConfig) *csarv1.AuditCaptureConfigProto {
	if ac == nil {
		return nil
	}
	pb := &csarv1.AuditCaptureConfigProto{
		Response:         ac.Response,
		ResponseMaxBytes: ac.ResponseMaxBytes,
		Use:              ac.Use,
		MaxBytes:         ac.MaxBytes,
		Redact:           ac.Redact,
		Fields:           ac.Fields,
		SensitiveFields:  ac.SensitiveFields,
		Mask:             ac.Mask,
	}
	if ac.Request != nil {
		pb.Request = *ac.Request
		pb.RequestSet = true
	}
	if ac.IncludeQuery != nil {
		pb.IncludeQuery = *ac.IncludeQuery
		pb.IncludeQuerySet = true
	}
	return pb
}

func auditCapturePoliciesMapToProto(policies map[string]config.AuditCaptureConfig) map[string]*csarv1.AuditCaptureConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.AuditCaptureConfigProto, len(policies))
	for name := range policies {
		cfg := policies[name]
		out[name] = auditCaptureToProto(&cfg)
	}
	return out
}

func corsToProto(cc *config.CORSConfig) *csarv1.CORSConfigProto {
	return &csarv1.CORSConfigProto{
		Use:              cc.Use,
		AllowedOrigins:   cc.AllowedOrigins,
		AllowedMethods:   cc.AllowedMethods,
		AllowedHeaders:   cc.AllowedHeaders,
		ExposedHeaders:   cc.ExposedHeaders,
		AllowCredentials: cc.AllowCredentials,
		MaxAge:           safeInt32(cc.MaxAge),
	}
}

func tenantToProto(t *config.TenantConfig) *csarv1.TenantConfigProto {
	return &csarv1.TenantConfigProto{
		Header:         t.Header,
		Backends:       t.Backends,
		DefaultBackend: t.Default,
	}
}

func cacheTTLRuleToProto(r config.CacheTTLRule) *csarv1.CacheTTLRuleProto {
	pb := &csarv1.CacheTTLRuleProto{
		When: r.When,
		From: r.From,
		To:   r.To,
	}
	if r.TTL.Duration != 0 {
		pb.Ttl = durationpb.New(r.TTL.Duration)
	}
	return pb
}

func cacheKeyQueryToProto(k *config.CacheKeyQueryConfig) *csarv1.CacheKeyQueryConfigProto {
	if k == nil {
		return nil
	}
	return &csarv1.CacheKeyQueryConfigProto{
		Include:   k.Include,
		Exclude:   k.Exclude,
		Sort:      k.Sort,
		DropEmpty: k.DropEmpty,
	}
}

func cacheResponseTTLRuleToProto(r config.CacheResponseTTLRule) *csarv1.CacheResponseTTLRuleProto {
	pb := &csarv1.CacheResponseTTLRuleProto{
		When:   r.When,
		Header: r.Header,
		Value:  r.Value,
	}
	if r.TTL.Duration != 0 {
		pb.Ttl = durationpb.New(r.TTL.Duration)
	}
	return pb
}

func cacheResponseTagToProto(r config.CacheResponseTag) *csarv1.CacheResponseTagProto {
	return &csarv1.CacheResponseTagProto{
		Header: r.Header,
		Prefix: r.Prefix,
	}
}

func cacheBypassToProto(b *config.CacheBypassConfig) *csarv1.CacheBypassConfigProto {
	if b == nil {
		return nil
	}
	headers := make([]*csarv1.CacheBypassHeaderProto, 0, len(b.Headers))
	for i := range b.Headers {
		h := b.Headers[i]
		headers = append(headers, &csarv1.CacheBypassHeaderProto{
			Name:                h.Name,
			Value:               h.Value,
			RequireGatewayScope: h.RequireGatewayScope,
		})
	}
	return &csarv1.CacheBypassConfigProto{Headers: headers}
}

func cacheCoalesceToProto(c *config.CacheCoalesceConfig) *csarv1.CacheCoalesceConfigProto {
	if c == nil {
		return nil
	}
	pb := &csarv1.CacheCoalesceConfigProto{
		Enabled:           c.Enabled,
		WaitTimeoutStatus: safeInt32(c.WaitTimeoutStatus),
	}
	if c.Wait.Duration != 0 {
		pb.Wait = durationpb.New(c.Wait.Duration)
	}
	return pb
}

func cacheToProto(cc *config.CacheConfig) *csarv1.CacheConfigProto {
	if cc == nil {
		return nil
	}
	pb := &csarv1.CacheConfigProto{
		Use:                cc.Use,
		Store:              cc.Store,
		Key:                cc.Key,
		FailMode:           cc.FailMode,
		TtlJitter:          cc.TTLJitter,
		MaxEntries:         safeInt32(cc.MaxEntries),
		MaxBodySize:        cc.MaxBodySize,
		MaxRequestBodySize: cc.MaxRequestBodySize,
		Methods:            cc.Methods,
		ContentTypes:       cc.ContentTypes,
		Namespaces:         cc.Namespaces,
		Tags:               cc.Tags,
		VaryHeaders:        cc.VaryHeaders,
		CacheStatuses:      cc.CacheStatuses,
	}
	if cc.Enabled != nil {
		pb.Enabled = *cc.Enabled
		pb.EnabledSet = true
	}
	if cc.TTL.Duration != 0 {
		pb.Ttl = durationpb.New(cc.TTL.Duration)
	}
	if cc.OperationTimeout.Duration != 0 {
		pb.OperationTimeout = durationpb.New(cc.OperationTimeout.Duration)
	}
	if len(cc.TTLRules) > 0 {
		pb.TtlRules = make([]*csarv1.CacheTTLRuleProto, 0, len(cc.TTLRules))
		for i := range cc.TTLRules {
			pb.TtlRules = append(pb.TtlRules, cacheTTLRuleToProto(cc.TTLRules[i]))
		}
	}
	if kq := cacheKeyQueryToProto(cc.KeyQuery); kq != nil {
		pb.KeyQuery = kq
	}
	if cc.StaleIfError.Duration != 0 {
		pb.StaleIfError = durationpb.New(cc.StaleIfError.Duration)
	}
	if cc.StaleWhileRevalidate.Duration != 0 {
		pb.StaleWhileRevalidate = durationpb.New(cc.StaleWhileRevalidate.Duration)
	}
	if len(cc.ResponseTTLRules) > 0 {
		pb.ResponseTtlRules = make([]*csarv1.CacheResponseTTLRuleProto, 0, len(cc.ResponseTTLRules))
		for i := range cc.ResponseTTLRules {
			pb.ResponseTtlRules = append(pb.ResponseTtlRules, cacheResponseTTLRuleToProto(cc.ResponseTTLRules[i]))
		}
	}
	if len(cc.ResponseTags) > 0 {
		pb.ResponseTags = make([]*csarv1.CacheResponseTagProto, 0, len(cc.ResponseTags))
		for i := range cc.ResponseTags {
			pb.ResponseTags = append(pb.ResponseTags, cacheResponseTagToProto(cc.ResponseTags[i]))
		}
	}
	if bp := cacheBypassToProto(cc.Bypass); bp != nil {
		pb.Bypass = bp
	}
	if col := cacheCoalesceToProto(cc.Coalesce); col != nil {
		pb.Coalesce = col
	}
	return pb
}

func cacheInvalidationToProto(ci *config.CacheInvalidationConfig) *csarv1.CacheInvalidationConfigProto {
	if ci == nil {
		return nil
	}
	pb := &csarv1.CacheInvalidationConfigProto{
		Use:            ci.Use,
		Store:          ci.Store,
		Tags:           ci.Tags,
		BumpNamespaces: ci.BumpNamespaces,
		OnStatus:       ci.OnStatus,
	}
	if ci.Enabled != nil {
		pb.Enabled = *ci.Enabled
		pb.EnabledSet = true
	}
	if ci.OperationTimeout.Duration != 0 {
		pb.OperationTimeout = durationpb.New(ci.OperationTimeout.Duration)
	}
	if ci.Debounce.Duration != 0 {
		pb.Debounce = durationpb.New(ci.Debounce.Duration)
	}
	return pb
}

func cachePoliciesMapToProto(policies map[string]config.CacheConfig) map[string]*csarv1.CacheConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.CacheConfigProto, len(policies))
	for name := range policies {
		cc := policies[name]
		out[name] = cacheToProto(&cc)
	}
	return out
}

func cacheInvalidationPoliciesMapToProto(policies map[string]config.CacheInvalidationConfig) map[string]*csarv1.CacheInvalidationConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.CacheInvalidationConfigProto, len(policies))
	for name := range policies {
		ci := policies[name]
		out[name] = cacheInvalidationToProto(&ci)
	}
	return out
}

func authValidateToProto(a *config.AuthValidateConfig) *csarv1.AuthValidateConfigProto {
	return &csarv1.AuthValidateConfigProto{
		Methods:               authMethodsToProto(a.Methods),
		Use:                   a.Use,
		Mode:                  a.Mode,
		JwksUrl:               a.JWKSURL,
		JwksTls:               a.JWKSTLS,
		SessionEndpoint:       a.SessionEndpoint,
		SessionTls:            a.SessionTLS,
		IntrospectionEndpoint: a.IntrospectionEndpoint,
		IntrospectionTls:      a.IntrospectionTLS,
		RequiredScope:         a.RequiredScope,
		AccountScopeAnyOf:     accountScopeAnyOfToProto(a.AccountScopeAnyOf),
		CredentialProfile:     a.CredentialProfile, ResourceNamespace: a.ResourceNamespace,
		ResourcePathParam: a.ResourcePathParam,
		ForwardHeaders:    a.ForwardHeaders,
		Issuer:            a.Issuer,
		Audiences:         a.Audiences,
		HeaderName:        a.HeaderName,
		TokenPrefix:       a.TokenPrefix,
		CacheTtl:          durationpb.New(a.CacheTTL.Duration),
		RequiredClaims:    a.RequiredClaims,
		ForwardClaims:     a.ForwardClaims,
		CookieName:        a.CookieName,
		IssueTokens:       issueTokensToProto(a.IssueTokens),
	}
}

func issueTokensToProto(tokens []config.IssueTokenConfig) []*csarv1.IssueTokenConfigProto {
	if len(tokens) == 0 {
		return nil
	}
	out := make([]*csarv1.IssueTokenConfigProto, 0, len(tokens))
	for _, token := range tokens {
		out = append(out, &csarv1.IssueTokenConfigProto{
			Profile:        token.Profile,
			InjectHeader:   token.InjectHeader,
			InjectFormat:   token.InjectFormat,
			OnMissingClaim: token.OnMissingClaim,
		})
	}
	return out
}

func accessControlToProto(a *config.AccessControlConfig) *csarv1.AccessControlProto {
	return &csarv1.AccessControlProto{
		AllowCidrs:        a.AllowCIDRs,
		TrustProxy:        a.TrustProxy,
		TrustedProxyCidrs: a.TrustedProxyCIDRs,
	}
}

func protocolToProto(p *config.ProtocolPolicy) *csarv1.ProtocolPolicyProto {
	pb := &csarv1.ProtocolPolicyProto{}
	if p.EmitWaitMS != nil {
		pb.EmitWaitMs = *p.EmitWaitMS
		pb.EmitWaitMsSet = true
	}
	if p.TransparentRetry != nil {
		pb.TransparentRetry = *p.TransparentRetry
		pb.TransparentRetrySet = true
	}
	if p.EmitClientHint != nil {
		pb.EmitClientHint = *p.EmitClientHint
		pb.EmitClientHintSet = true
	}
	return pb
}

func debugHeadersToProto(d *config.DebugHeadersConfig) *csarv1.DebugHeadersProto {
	pb := &csarv1.DebugHeadersProto{
		Enabled:         d.Enabled,
		RequestIdHeader: d.RequestIDHeader,
	}
	if d.EmitRouteID != nil {
		pb.EmitRouteId = *d.EmitRouteID
		pb.EmitRouteIdSet = true
	}
	return pb
}

// ---------------------------------------------------------------------------
// Top-level policy map converters
// ---------------------------------------------------------------------------

func circuitBreakersToProto(cbs map[string]config.CircuitBreakerProfile) map[string]*csarv1.CircuitBreakerProfileProto {
	if len(cbs) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.CircuitBreakerProfileProto, len(cbs))
	for name, cb := range cbs {
		out[name] = &csarv1.CircuitBreakerProfileProto{
			MaxRequests:      cb.MaxRequests,
			Interval:         durationpb.New(cb.Interval.Duration),
			Timeout:          durationpb.New(cb.Timeout.Duration),
			FailureThreshold: cb.FailureThreshold,
		}
	}
	return out
}

func securityProfilesToProto(profiles map[string]config.SecurityConfig) map[string]*csarv1.SecurityConfigProto {
	if len(profiles) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.SecurityConfigProto, len(profiles))
	for name := range profiles {
		s := profiles[name]
		out[name] = securityToProto(&s)
	}
	return out
}

func throttlingPoliciesToProto(policies map[string]config.ThrottlingPolicy) map[string]*csarv1.ThrottlingPolicyProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.ThrottlingPolicyProto, len(policies))
	for name := range policies {
		p := policies[name]
		tp := &csarv1.ThrottlingPolicyProto{
			Rps:             p.RPS,
			Burst:           safeInt32(p.Burst),
			MaxWait:         durationpb.New(p.MaxWait.Duration),
			Backend:         p.Backend,
			Key:             p.Key,
			ExcludeIps:      p.ExcludeIPs,
			ClientLimitMode: p.ClientLimitMode,
			Quotas:          quotasToProto(p.Quotas),
		}
		if len(p.VIPOverrides) > 0 {
			tp.VipOverrides = make([]*csarv1.VIPOverrideProto, 0, len(p.VIPOverrides))
			for _, v := range p.VIPOverrides {
				tp.VipOverrides = append(tp.VipOverrides, &csarv1.VIPOverrideProto{
					Header: v.Header,
					Values: v.Values,
				})
			}
		}
		out[name] = tp
	}
	return out
}

func corsPoliciesMapToProto(policies map[string]config.CORSConfig) map[string]*csarv1.CORSConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.CORSConfigProto, len(policies))
	for name := range policies {
		c := policies[name]
		out[name] = corsToProto(&c)
	}
	return out
}

func retryPoliciesMapToProto(policies map[string]config.RetryConfig) map[string]*csarv1.RetryConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.RetryConfigProto, len(policies))
	for name := range policies {
		r := policies[name]
		out[name] = retryToProto(&r)
	}
	return out
}

func redactPoliciesMapToProto(policies map[string]config.RedactConfig) map[string]*csarv1.RedactConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.RedactConfigProto, len(policies))
	for name := range policies {
		r := policies[name]
		out[name] = redactToProto(&r)
	}
	return out
}

func authValidatePoliciesMapToProto(policies map[string]config.AuthValidateConfig) map[string]*csarv1.AuthValidateConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.AuthValidateConfigProto, len(policies))
	for name := range policies {
		a := policies[name]
		out[name] = authValidateToProto(&a)
	}
	return out
}

func authzToProto(a *config.AuthzRouteConfig) *csarv1.AuthzRouteConfigProto {
	out := &csarv1.AuthzRouteConfigProto{
		Use:          a.Use,
		PolicyName:   a.PolicyName,
		Subject:      a.Subject,
		Resource:     a.Resource,
		Action:       a.Action,
		ScopeType:    a.ScopeType,
		ScopeId:      a.ScopeID,
		StripHeaders: a.StripHeaders,
	}
	if len(a.AnyOf) > 0 {
		out.AnyOf = make([]*csarv1.AuthzRouteConfigProto, 0, len(a.AnyOf))
		for i := range a.AnyOf {
			out.AnyOf = append(out.AnyOf, authzToProto(&a.AnyOf[i]))
		}
	}
	return out
}

func authzPoliciesMapToProto(policies map[string]config.AuthzRouteConfig) map[string]*csarv1.AuthzRouteConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.AuthzRouteConfigProto, len(policies))
	for name := range policies {
		a := policies[name]
		out[name] = authzToProto(&a)
	}
	return out
}

func backendTLSPoliciesToProto(policies map[string]config.BackendTLSPolicy) map[string]*csarv1.BackendTLSConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.BackendTLSConfigProto, len(policies))
	for name, p := range policies {
		out[name] = &csarv1.BackendTLSConfigProto{
			InsecureSkipVerify: p.InsecureSkipVerify,
			CaFile:             p.CAFile,
			CertFile:           p.CertFile,
			KeyFile:            p.KeyFile,
		}
	}
	return out
}

func backendPoolsToProto(policies map[string]config.BackendPoolConfig) map[string]*csarv1.BackendPoolConfigProto {
	if len(policies) == 0 {
		return nil
	}
	out := make(map[string]*csarv1.BackendPoolConfigProto, len(policies))
	for name, p := range policies {
		out[name] = &csarv1.BackendPoolConfigProto{
			MaxIdleConns:          safeInt32(p.MaxIdleConns),
			MaxIdleConnsPerHost:   safeInt32(p.MaxIdleConnsPerHost),
			MaxConnsPerHost:       safeInt32(p.MaxConnsPerHost),
			DialTimeout:           durationpb.New(p.DialTimeout.Duration),
			TlsHandshakeTimeout:   durationpb.New(p.TLSHandshakeTimeout.Duration),
			ResponseHeaderTimeout: durationpb.New(p.ResponseHeaderTimeout.Duration),
			IdleConnTimeout:       durationpb.New(p.IdleConnTimeout.Duration),
			ExpectContinueTimeout: durationpb.New(p.ExpectContinueTimeout.Duration),
		}
	}
	return out
}

func authMethodsToProto(methods []config.AuthValidateConfig) []*csarv1.AuthValidateConfigProto {
	if methods == nil {
		return nil
	}
	out := make([]*csarv1.AuthValidateConfigProto, 0, len(methods))
	for i := range methods {
		out = append(out, authValidateToProto(&methods[i]))
	}
	return out
}

func quotasToProto(quotas []config.RequestQuota) []*throttlev1.RequestQuota {
	if quotas == nil {
		return nil
	}
	out := make([]*throttlev1.RequestQuota, 0, len(quotas))
	for _, q := range quotas {
		out = append(out, &throttlev1.RequestQuota{Name: q.Name, Key: q.Key, Requests: safeInt32(q.Requests), Window: durationpb.New(q.Window.Duration)})
	}
	return out
}

func accountScopeAnyOfToProto(scopes []string) *configv1.AccountScopeAnyOf {
	if scopes == nil {
		return nil
	}
	return &configv1.AccountScopeAnyOf{PolicyVersion: 1, Scopes: append([]string{}, scopes...)}
}
