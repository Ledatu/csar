package router

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auditcore "github.com/ledatu/csar-core/audit"
	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
	pb "github.com/ledatu/csar-proto/csar/authz/v1"
	"github.com/ledatu/csar/internal/authz"
	"github.com/ledatu/csar/internal/config"
	"google.golang.org/grpc"
)

type releaseRecorder struct {
	stubAuditRecorder
	release func(context.Context, *auditcore.Event) error
}

func (r *releaseRecorder) RecordSync(ctx context.Context, ev *auditcore.Event) error {
	return r.release(ctx, ev)
}

func releaseFixture(t *testing.T, recorder *releaseRecorder, configure ...func(*config.Config)) (*Router, *atomic.Int32) {
	t.Helper()
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session")
		if err != nil || cookie.Value == "denied" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set(gatewayctx.HeaderSubject, cookie.Value)
		w.Header().Set(authntokens.HeaderSessionExpiresAt, time.Now().Add(time.Minute).Format(time.RFC3339Nano))
		if err := gatewayctx.SetCaller(w.Header(), &caller.Identity{Version: 1, CallerKind: caller.Human, CallerID: cookie.Value, OwnerSubject: cookie.Value, EffectiveSubject: cookie.Value, CredentialKind: caller.Session, Assurance: caller.Verified}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(issuer.Close)
	calls := &atomic.Int32{}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.URL.Query().Get("slow") == "1" {
			time.Sleep(500 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"protected":"report"}`))
	}))
	t.Cleanup(backend.Close)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	permissions := &forwardPermission{}
	permissions.allowed.Store(true)
	server := grpc.NewServer()
	pb.RegisterAuthzServiceServer(server, permissions)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	client, err := authz.New(&config.AuthzClientConfig{Address: listener.Addr().String(), AllowInsecure: true}, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	mode := config.AuditModeAll
	cfg := newTestConfig(map[string]config.PathConfig{"/report": {"get": {Backend: config.BackendConfig{TargetURL: backend.URL}, AuthValidate: &config.AuthValidateConfig{Mode: "session", SessionEndpoint: issuer.URL, CookieName: "session"}, Authz: &config.AuthzRouteConfig{Subject: "{header.X-Gateway-Subject}", ScopeType: "tenant", ScopeID: "wildberries:cabinet", Resource: "report", Action: "read"}, Audit: &mode, AuditRelease: true, Cache: &config.CacheConfig{Key: "shared-authorized-report", TTL: config.Duration{Duration: time.Minute}}}}})
	for _, apply := range configure {
		apply(cfg)
	}
	router, err := New(cfg, newTestLogger(), func(r *Router) { r.auditClient = recorder }, WithAuthzClient(client))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(router.Close)
	return router, calls
}

func TestReleaseReceiptGuardsMissHitAndCurrentCaller(t *testing.T) {
	var receipts []*auditcore.Event
	fail := false
	recorder := &releaseRecorder{release: func(_ context.Context, ev *auditcore.Event) error {
		receipts = append(receipts, ev)
		if fail {
			return errors.New("uncertain receipt")
		}
		return nil
	}}
	router, calls := releaseFixture(t, recorder)
	send := func(subject string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/report", nil)
		r.AddCookie(&http.Cookie{Name: "session", Value: subject})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	if w := send("first"); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	fail = true
	if w := send("second"); w.Code != 503 || w.Header().Get("X-CSAR-Status") != "audit_unavailable" || strings.Contains(w.Body.String(), "protected") {
		t.Fatal("HIT bypassed uncertain receipt", w.Code, w.Body.String())
	}
	fail = false
	if w := send("second"); w.Code != 200 || w.Header().Get("X-CSAR-Cache") != "HIT" {
		t.Fatal("warm cache unavailable after receipt", w.Code)
	}
	if w := send("denied"); w.Code != 401 {
		t.Fatal("authentication denied request passed")
	}
	if calls.Load() != 1 || len(receipts) != 3 || receipts[0].Caller.CallerID != "first" || receipts[2].Caller.CallerID != "second" || receipts[0].ID == receipts[2].ID {
		t.Fatal("receipt/cache reused actor or dispatch")
	}
	if !strings.Contains(string(recorder.events[2].Metadata), receipts[2].ID) || !strings.Contains(string(recorder.events[2].Metadata), "HIT") {
		t.Fatal("final event lost receipt/cache correlation")
	}
}

func TestReleaseWaitsAndCancellationNeverDispatches(t *testing.T) {
	started := make(chan struct{})
	recorder := &releaseRecorder{release: func(ctx context.Context, _ *auditcore.Event) error { close(started); <-ctx.Done(); return ctx.Err() }}
	router, calls := releaseFixture(t, recorder)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "GET", "/report", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "user"})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { w := httptest.NewRecorder(); router.ServeHTTP(w, req); done <- w }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("receipt was not requested")
	}
	select {
	case <-done:
		t.Fatal("protected data released before receipt")
	default:
	}
	if calls.Load() != 0 {
		t.Fatal("backend dispatched before receipt")
	}
	cancel()
	select {
	case w := <-done:
		if w.Code != 503 || strings.Contains(w.Body.String(), "protected") {
			t.Fatal("cancellation released data")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("receipt cancellation unbounded")
	}
	if calls.Load() != 0 {
		t.Fatal("cancelled receipt dispatched backend")
	}
}

func TestLateProtectedResponseCannotReleaseExpiredData(t *testing.T) {
	for _, flush := range []bool{false, true} {
		t.Run(fmt.Sprint(flush), func(t *testing.T) {
			fresh := true
			raw := httptest.NewRecorder()
			guard := &releaseWriter{ResponseWriter: raw, header: make(http.Header), fresh: func() bool { return fresh }}
			guard.Header().Set("X-Private", "protected-header")
			guard.Header().Set("Trailer", "X-Private-Trailer")
			fresh = false // a slow cache/backend completes after the source expires
			if flush {
				if err := guard.FlushError(); err == nil {
					t.Fatal("expired flush succeeded")
				}
			}
			if _, err := guard.Write([]byte("protected-body")); err == nil {
				t.Fatal("expired body accepted")
			}
			guard.Header().Set("X-Private-Trailer", "protected-trailer")
			guard.finish()
			if raw.Code != 401 || strings.Contains(raw.Body.String(), "protected-body") || raw.Header().Get("X-Private") != "" || raw.Header().Get("Trailer") != "" || raw.Header().Get("X-Private-Trailer") != "" {
				t.Fatal("expired response leaked headers/body/trailers", raw)
			}
		})
	}
}

// A capability/ordinary read may prime the same authentication cache immediately
// before a cold report. The report must not inherit the last fraction of its lease.
func TestProtectedSlowReportRefreshesSessionBeforeDispatch(t *testing.T) {
	for _, selected := range []bool{false, true} {
		t.Run(fmt.Sprint(selected), func(t *testing.T) {
			var validations atomic.Int32
			var revoked, unavailable, expiresDuringRead atomic.Bool
			issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				validations.Add(1)
				if unavailable.Load() {
					w.WriteHeader(503)
					return
				}
				if revoked.Load() {
					w.WriteHeader(401)
					return
				}
				expiry := time.Now().Add(time.Hour)
				if expiresDuringRead.Load() {
					expiry = time.Now().Add(100 * time.Millisecond)
				}
				w.Header().Set(authntokens.HeaderSessionExpiresAt, expiry.Format(time.RFC3339Nano))
				w.Header().Set(gatewayctx.HeaderSubject, "reader")
				if err := gatewayctx.SetCaller(w.Header(), &caller.Identity{Version: 1, CallerKind: caller.Human, CallerID: "reader", OwnerSubject: "reader", EffectiveSubject: "reader", CredentialKind: caller.Session, Assurance: caller.Verified}); err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(issuer.Close)
			recorder := &releaseRecorder{release: func(context.Context, *auditcore.Event) error { return nil }}
			router, calls := releaseFixture(t, recorder, func(cfg *config.Config) {
				report := cfg.Paths["/report"]["get"]
				session := config.AuthValidateConfig{Mode: "session", SessionEndpoint: issuer.URL, CookieName: "session", CacheTTL: config.Duration{Duration: time.Second}}
				report.AuthValidate = &session
				if selected {
					alternate := session
					alternate.CookieName = "alternate-session"
					report.AuthValidate = &config.AuthValidateConfig{Mode: "select", Methods: []config.AuthValidateConfig{session, alternate}}
				}
				cfg.Paths["/report"]["get"] = report
				warm := report
				warm.AuditRelease = false
				warm.Cache = nil
				cfg.Paths["/warm"] = config.PathConfig{"get": warm}
				expired := report
				expired.Cache = nil
				cfg.Paths["/expired"] = config.PathConfig{"get": expired}
			})
			send := func(path string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.AddCookie(&http.Cookie{Name: "session", Value: "valid"})
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				return w
			}
			if w := send("/warm"); w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			time.Sleep(750 * time.Millisecond)
			if w := send("/report?slow=1"); w.Code != 200 || validations.Load() != 2 {
				t.Fatal("slow report reused near-expired authentication", w.Code, w.Body.String(), validations.Load())
			}
			before := calls.Load()
			if w := send("/report?slow=1"); w.Code != 200 || w.Header().Get("X-CSAR-Cache") != "HIT" || calls.Load() != before || validations.Load() != 3 {
				t.Fatal("fresh authentication broke result cache", w.Code, w.Header(), validations.Load())
			}
			revoked.Store(true)
			if w := send("/report?slow=1"); w.Code != 401 || calls.Load() != before {
				t.Fatal("cached report bypassed revocation", w.Code)
			}
			revoked.Store(false)
			unavailable.Store(true)
			if w := send("/report?slow=1"); w.Code != 502 || calls.Load() != before {
				t.Fatal("issuer failure fell back to cached authentication", w.Code)
			}
			unavailable.Store(false)
			expiresDuringRead.Store(true)
			if w := send("/expired?slow=1"); w.Code != 401 || strings.Contains(w.Body.String(), `"protected":"report"`) {
				t.Fatal("genuine source expiry released protected data", w.Code, w.Body.String())
			}
		})
	}
}
