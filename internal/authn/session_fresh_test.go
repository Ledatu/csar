package authn

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
)

func TestSessionFreshValidationRenewsIssuerConfirmationOnly(t *testing.T) {
	var calls atomic.Int32
	var revoked, unavailable atomic.Bool
	var expires atomic.Int64
	expires.Store(time.Now().Add(time.Hour).UnixNano())
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if unavailable.Load() {
			w.WriteHeader(503)
			return
		}
		if revoked.Load() {
			w.WriteHeader(401)
			return
		}
		w.Header().Set(authntokens.HeaderSessionExpiresAt, time.Unix(0, expires.Load()).Format(time.RFC3339Nano))
		w.Header().Set(gatewayctx.HeaderSubject, "reader")
		if err := gatewayctx.SetCaller(w.Header(), &caller.Identity{Version: 1, CallerKind: caller.Human, CallerID: "reader", OwnerSubject: "reader", EffectiveSubject: "reader", CredentialKind: caller.Session, Assurance: caller.Verified}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(issuer.Close)
	v := NewSessionValidator(newTestLogger(), issuer.Client())
	send := func(fresh bool) (int, time.Time) {
		var until time.Time
		h := v.Wrap(SessionConfig{Endpoint: issuer.URL, CookieName: "session", CacheTTL: 30 * time.Second, FreshValidation: fresh}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			source, ok := SourceFromContext(r.Context())
			if !ok {
				t.Error("verified session source missing")
			} else {
				until = source.ValidUntil
			}
			w.WriteHeader(204)
		}))
		req := httptest.NewRequest(http.MethodGet, "/report", nil)
		req.AddCookie(&http.Cookie{Name: "session", Value: "synthetic"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code, until
	}
	code, first := send(false)
	if code != 204 {
		t.Fatal(code)
	}
	if code, until := send(false); code != 204 || calls.Load() != 1 || !until.Equal(first) {
		t.Fatal("ordinary cache renewed its source clock", code, until, first)
	}
	v.mu.Lock()
	for _, entry := range v.cache {
		entry.fetchedAt = time.Now().Add(-29 * time.Second)
		entry.expiresAt = time.Now().Add(time.Second)
	}
	v.mu.Unlock()
	if code, until := send(false); code != 204 || calls.Load() != 1 || time.Until(until) > 2*time.Second {
		t.Fatal("ordinary authentication cache changed", code, until)
	}
	if code, until := send(true); code != 204 || calls.Load() != 2 || time.Until(until) < 29*time.Second || time.Until(until) > 30*time.Second {
		t.Fatal("protected session reused stale lease or extended TTL", code, until)
	}
	bound := time.Now().Add(5 * time.Second)
	expires.Store(bound.UnixNano())
	if code, until := send(true); code != 204 || until.After(bound) || time.Until(until) > 5*time.Second {
		t.Fatal("fresh validation extended actual session expiry", code, until, bound)
	}
	unavailable.Store(true)
	if code, _ := send(true); code != 502 || calls.Load() != 4 {
		t.Fatal("issuer failure reused cached identity", code, calls.Load())
	}
	unavailable.Store(false)
	revoked.Store(true)
	if code, _ := send(true); code != 401 || calls.Load() != 5 {
		t.Fatal("revoked session reused cached identity", code, calls.Load())
	}
}
