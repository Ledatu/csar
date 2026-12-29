package router

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar-core/jwtx"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/requestquota"
	"github.com/redis/go-redis/v9"
)

func TestVerifiedSelectorAdmission(t *testing.T) {
	keys, err := jwtx.GenerateKeyPair("EdDSA")
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jwtx.NewJWKFromPublicKey(keys.PublicKey, keys.KID)
	if err != nil {
		t.Fatal(err)
	}
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if e := json.NewEncoder(w).Encode(jwtx.JWKS{Keys: []jwtx.JWK{*jwk}}); e != nil {
			t.Error(e)
		}
	}))
	defer issuer.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(requestquota.ObservationHeader) != "" {
			t.Error("private observation forwarded")
		}
		w.Header().Set(requestquota.ObservationHeader, "private")
		w.WriteHeader(200)
	}))
	defer upstream.Close()
	mr := miniredis.RunT(t)
	now := time.Now().UTC()
	mr.SetTime(now)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer client.Close()
	const subject = "svc:reader"
	s := config.TrafficSelector{Scope: "path.id", Default: "basic", RequirePath: map[string]string{"market": "one"}, Attribute: config.TrafficAttribute{Source: "service_observation", Name: "plan", Subject: subject, MaxAge: config.Duration{Duration: time.Hour}}, Rules: []config.TrafficRule{{Priority: 1, Profile: "paid", When: config.TrafficMatch{ValueIn: []string{"PLUS"}}}}}
	cfg := newTestConfig(map[string]config.PathConfig{})
	for _, suffix := range []string{"history", "search"} {
		cfg.Paths["/{market}/{id}/"+suffix] = config.PathConfig{"get": {
			Backend: config.BackendConfig{TargetURL: upstream.URL}, AuthValidate: &config.AuthValidateConfig{Mode: "jwt", Issuer: "issuer", Audiences: []string{"test"}, JWKSURL: issuer.URL, RequiredClaims: map[string]string{"sub": subject}},
			Traffic: &config.TrafficConfig{RPS: 1000, Burst: 100, Backend: "redis", Key: "pace:{path.id}", Quotas: []config.RequestQuota{{Key: "shared:{path.id}", Name: "day", Window: config.Duration{Duration: 24 * time.Hour}, Requests: 1}}, Selection: &config.TrafficSelection{Selector: s, Limits: map[string][]int{"basic": {1}, "paid": {5}}}},
		}}
	}
	build := func() *Router {
		r, e := New(cfg, newTestLogger(), WithRedisClient(client))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(r.Close)
		return r
	}
	one, two := build(), build()
	principal := &caller.Identity{Version: 1, CallerKind: caller.Service, CallerID: subject, EffectiveSubject: subject, CredentialKind: caller.STS, Assurance: caller.Verified}
	token, err := jwtx.Sign(keys, jwt.MapClaims{"sub": subject, "caller": principal, "iss": "issuer", "aud": "test", "exp": now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	a, b := uuid.NewString(), uuid.NewString()
	observation := func(id, value string, age time.Duration) string {
		return fmt.Sprintf("v1|plan|%s|%d|%s|%s", id, now.Add(-age).UnixMilli(), uuid.NewString(), value)
	}
	send := func(router *Router, path string, want int, headers ...string) {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set(gatewayctx.HeaderCsarAuthorization, "Bearer "+token)
		for _, h := range headers {
			r.Header.Add(requestquota.ObservationHeader, h)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get(requestquota.ObservationHeader) != "" {
			t.Fatalf("status %d want %d %s", w.Code, want, w.Body.String())
		}
	}
	history, search := "/one/"+a+"/history", "/one/"+a+"/search"
	plus := observation(a, "PLUS", time.Minute)
	send(one, history, 200)
	send(two, search, 503)
	send(one, search, 400, plus, plus)
	send(two, history, 400, observation(b, "PLUS", 0))
	send(one, "/other/"+a+"/history", 400, plus)
	send(one, history, 503, observation(a, "PLUS", 2*time.Hour))
	send(one, history, 503, observation(a, "PLUS", -time.Hour))
	send(two, search, 200, plus)
	send(one, history, 503, observation(a, "UNKNOWN", time.Second))
	send(two, search, 503, plus)
	send(one, history, 503, observation(a, "PLUS", time.Second))
	send(two, "/one/"+b+"/search", 200)
	send(build(), history, 200, observation(a, "PLUS", 0))
}
