package authn

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
)

func tokenCaller(kind caller.CredentialKind) *caller.Identity {
	return &caller.Identity{Version: caller.Version, CallerKind: caller.Agent, CallerID: "caller:1", OwnerSubject: "user:1",
		EffectiveSubject: "user:1", CredentialKind: kind, CredentialID: "key:1", Assurance: caller.Verified}
}

func TestUniversalGrantPreservesIssuerCredentialVocabulary(t *testing.T) {
	for _, bad := range []bool{false, true} {
		result := authntokens.DelegationResult{Active: true, Subject: "user:1", CredentialID: "key:1", Purpose: authntokens.GrantExchange,
			Audience: "projects", Scope: "documents:read", ExpiresAt: time.Now().Add(time.Minute), DelegatedToken: "new-proof", Identity: tokenCaller(caller.APIKey)}
		if bad {
			result.Identity.CredentialID = "foreign"
		}
		issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := json.NewEncoder(w).Encode(result); err != nil {
				t.Error(err)
			}
		}))
		v := NewTokenValidator(slog.New(slog.NewTextHandler(io.Discard, nil)), issuer.Client())
		seen := false
		h := v.Wrap(TokenConfig{Mode: authntokens.GrantExchange, Endpoint: issuer.URL, RequiredScope: "documents:read", Audiences: []string{"projects"}}, gatewayctx.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen = true
			id, _ := gatewayctx.FromContext(r.Context())
			if id.Caller == nil || id.Caller.CredentialKind != caller.APIKey || r.Header.Get("Authorization") != "Bearer new-proof" {
				t.Fatal("universal exchange assumed an OAuth-only credential or lost its proof")
			}
			w.WriteHeader(http.StatusNoContent)
		})))
		r := httptest.NewRequest(http.MethodGet, "/projects", nil)
		r.Header.Set("Authorization", "Bearer old-access")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		issuer.Close()
		want := http.StatusNoContent
		if bad {
			want = http.StatusBadGateway
		}
		if w.Code != want || seen == bad {
			t.Fatal("universal issuer binding mismatch", w.Code)
		}
	}
}
