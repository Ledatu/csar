package authn

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
)

func TestAccountScopeAlternativesSelectOnlyOneConsentedScope(t *testing.T) {
	for _, mode := range []string{authntokens.GrantExchangeV2, authntokens.GrantDiscoveryV2} {
		for _, scenario := range []string{"facts:read", "documents:read", "catalog:read", "none", "foreign-consent", "revoked", "outage", "malformed", "missing-active", "malformed-inactive", "foreign-active", "resource-active", "expired-active"} {
			t.Run(mode+"/"+scenario, func(t *testing.T) {
				seen := []string{}
				issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					var in authntokens.DelegationRequestV2
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.Validate() != nil || in.Resource != nil {
						t.Error("invalid account-only query")
						w.WriteHeader(400)
						return
					}
					seen = append(seen, in.Scope)
					switch scenario {
					case "outage":
						w.WriteHeader(503)
						return
					case "malformed":
						_, _ = io.WriteString(w, `{"version":2,"active":false,"active":true}`)
						return
					case "missing-active":
						_, _ = io.WriteString(w, `{"version":2}`)
						return
					case "malformed-inactive":
						_, _ = io.WriteString(w, `{"version":2,"active":false,"scope":"foreign:read"}`)
						return
					}
					active := scenario == in.Scope || strings.HasSuffix(scenario, "active")
					out := authntokens.DelegationResultV2{Version: 2, Active: active}
					if active {
						kind := caller.DelegationProof
						if mode == authntokens.GrantExchangeV2 {
							kind = caller.APIKey
							out.DelegatedToken = "account-proof"
						}
						out.Purpose = in.Purpose
						out.ProfileID = in.ProfileID
						out.ProfileRevision = 4
						out.Audience = in.Audience
						out.Scope = in.Scope
						out.Namespace = in.Namespace
						out.Identity = &caller.Identity{Version: 1, CallerKind: caller.Agent, CallerID: "agent", OwnerSubject: "owner", EffectiveSubject: "owner", CredentialID: "original-grant", CredentialKind: kind, Assurance: caller.Verified}
						out.ExpiresAt = time.Now().Add(time.Minute)
						switch scenario {
						case "foreign-active":
							out.Scope = "foreign:read"
						case "resource-active":
							out.AuthorizedScope = &authntokens.ScopeRef{Type: "tenant", ID: "workspace:foreign"}
						case "expired-active":
							out.ExpiresAt = time.Now().Add(-time.Minute)
						}
					}
					if err := json.NewEncoder(w).Encode(out); err != nil {
						t.Error(err)
					}
				}))
				defer issuer.Close()
				v := NewTokenValidator(slog.New(slog.NewTextHandler(io.Discard, nil)), issuer.Client())
				called := false
				h := v.Wrap(TokenConfig{Mode: mode, Endpoint: issuer.URL, CredentialProfile: "facts", ResourceNamespace: "workspace", AccountScopeAnyOf: []string{"facts:read", "documents:read", "catalog:read"}, Audiences: []string{"https://facts.test"}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					called = true
					if r.Header.Get(gatewayctx.HeaderScopes) != scenario || r.Header.Get(gatewayctx.HeaderTenant) != "" || r.Header.Get(gatewayctx.HeaderAuthzResult) != "" {
						t.Error("account admission created a scope union or resource authority")
					}
					source, ok := SourceFromContext(r.Context())
					if !ok || source.Account == nil || source.Account.ProfileID != "facts" || source.Account.ProfileRevision != 4 || source.Account.Audience != "https://facts.test" {
						t.Error("original account binding lost")
					}
					if mode == authntokens.GrantExchangeV2 && r.Header.Get("Authorization") != "Bearer account-proof" || mode == authntokens.GrantDiscoveryV2 && r.Header.Get(gatewayctx.HeaderCsarAuthorization) != "" {
						t.Error("wrong credential forwarding")
					}
					w.WriteHeader(204)
				}))
				r := httptest.NewRequest("POST", "/account", nil)
				header := gatewayctx.HeaderCsarAuthorization
				if mode == authntokens.GrantExchangeV2 {
					header = "Authorization"
				}
				r.Header.Set(header, "Bearer credential")
				r.Header.Set(gatewayctx.HeaderTenant, "forged")
				r.Header.Set(gatewayctx.HeaderAuthzResult, "allow")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				want, calls := 204, 1
				switch scenario {
				case "documents:read":
					calls = 2
				case "catalog:read":
					calls = 3
				case "none", "foreign-consent", "revoked":
					want, calls = 401, 3
				case "outage", "malformed", "missing-active", "malformed-inactive":
					want = 502
				case "foreign-active", "resource-active", "expired-active":
					want = 403
				}
				if w.Code != want || len(seen) != calls || called != (want == 204) || !slices.Equal(seen, []string{"facts:read", "documents:read", "catalog:read"}[:calls]) {
					t.Fatal(w.Code, seen, called)
				}
			})
		}
	}
}

func TestAccountScopeAlternativesInvalidPolicyDoesNotReachIssuer(t *testing.T) {
	calls := 0
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(500) }))
	defer issuer.Close()
	v := NewTokenValidator(slog.New(slog.NewTextHandler(io.Discard, nil)), issuer.Client())
	for _, tc := range []struct {
		mode, required string
		scopes         []string
	}{{authntokens.GrantResourceV2, "", []string{"facts:read"}}, {"token", "facts:read", []string{"facts:read"}}, {authntokens.GrantExchange, "facts:read", []string{"facts:read"}}, {authntokens.AccessResourceV2, "", []string{"facts:read"}}, {authntokens.GrantExchangeV2, "facts:read", []string{"facts:read"}}, {authntokens.GrantExchangeV2, "", []string{}}, {authntokens.GrantExchangeV2, "", []string{"facts:read", "facts:read"}}} {
		h := v.Wrap(TokenConfig{Mode: tc.mode, Endpoint: issuer.URL, RequiredScope: tc.required, AccountScopeAnyOf: tc.scopes, CredentialProfile: "facts", ResourceNamespace: "workspace", Audiences: []string{"https://facts.test"}}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("invalid policy admitted") }))
		r := httptest.NewRequest("POST", "/account", nil)
		header := "Authorization"
		if tc.mode == authntokens.GrantResourceV2 {
			header = gatewayctx.HeaderCsarAuthorization
		}
		r.Header.Set(header, "Bearer credential")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	if calls != 0 {
		t.Fatal("invalid policy reached issuer", calls)
	}
}

func TestAccountScopeAdmissionHasNoApplicationDefaults(t *testing.T) {
	for _, policy := range []struct{ profile, namespace, audience, scope string }{{"project-reader", "projects", "https://first.example.test", "projects:inspect"}, {"document-reader", "documents", "https://second.example.test", "documents:observe"}} {
		t.Run(policy.profile, func(t *testing.T) {
			issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in authntokens.DelegationRequestV2
				if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
					t.Error(err)
					return
				}
				if in.ProfileID != policy.profile || in.Namespace != policy.namespace || in.Audience != policy.audience || in.Scope != policy.scope {
					t.Error("configured policy changed")
				}
				out := authntokens.DelegationResultV2{Version: 2, Active: true, Purpose: in.Purpose, ProfileID: in.ProfileID, ProfileRevision: 9, Audience: in.Audience, Scope: in.Scope, Namespace: in.Namespace, Identity: &caller.Identity{Version: 1, CallerKind: caller.Application, CallerID: "application", OwnerSubject: "owner", EffectiveSubject: "owner", CredentialID: "proof", CredentialKind: caller.DelegationProof, Assurance: caller.Verified}, ExpiresAt: time.Now().Add(time.Minute)}
				if err := json.NewEncoder(w).Encode(out); err != nil {
					t.Error(err)
				}
			}))
			defer issuer.Close()
			v := NewTokenValidator(slog.New(slog.NewTextHandler(io.Discard, nil)), issuer.Client())
			h := v.Wrap(TokenConfig{Mode: authntokens.GrantDiscoveryV2, Endpoint: issuer.URL, CredentialProfile: policy.profile, ResourceNamespace: policy.namespace, AccountScopeAnyOf: []string{policy.scope}, Audiences: []string{policy.audience}}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get(gatewayctx.HeaderScopes) != policy.scope {
					t.Error("scope not selected from configuration")
				}
				w.WriteHeader(204)
			}))
			r := httptest.NewRequest("GET", "/account", nil)
			r.Header.Set(gatewayctx.HeaderCsarAuthorization, "Bearer credential")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 204 {
				t.Fatal(w.Code)
			}
		})
	}
}
