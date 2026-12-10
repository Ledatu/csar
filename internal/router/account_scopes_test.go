package router

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar-core/gatewayctx"
	configv1 "github.com/ledatu/csar-proto/csar/config/v1"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/protoconv"
	csarv1 "github.com/ledatu/csar/proto/csar/v1"
	"google.golang.org/protobuf/proto"
)

func TestAccountScopeProtoRouterIssuerAndBackendStayExactlyBound(t *testing.T) {
	seen := []string{}
	issuer, issuerTLS := forwardingTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in authntokens.DelegationRequestV2
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.ProfileID != "document-reader" || in.Namespace != "documents" || in.Audience != "https://documents.example.test" || in.Resource != nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("configuration or verified issuer binding changed")
			w.WriteHeader(400)
			return
		}
		seen = append(seen, in.Scope)
		out := authntokens.DelegationResultV2{Version: 2}
		if in.Scope == "documents:inspect" {
			out = authntokens.DelegationResultV2{Version: 2, Active: true, Purpose: in.Purpose, ProfileID: in.ProfileID, ProfileRevision: 7, Audience: in.Audience, Scope: in.Scope, Namespace: in.Namespace, Identity: &caller.Identity{Version: 1, CallerKind: caller.Application, CallerID: "application", OwnerSubject: "owner", EffectiveSubject: "owner", CredentialID: "original-grant", CredentialKind: caller.DelegationProof, Assurance: caller.Verified}, ExpiresAt: time.Now().Add(time.Minute)}
		}
		if err := json.NewEncoder(w).Encode(out); err != nil {
			t.Error(err)
		}
	}))
	backendCalls := 0
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendCalls++
		id, err := gatewayctx.FromRequestChecked(r)
		if err != nil || id.Subject != "owner" || id.CredentialID != "original-grant" || r.Header.Get(gatewayctx.HeaderScopes) != "documents:inspect" || id.Tenant != "" || id.AuthzResult != "" || r.Header.Get("Authorization") != "" || r.Header.Get(gatewayctx.HeaderCsarAuthorization) != "" {
			t.Error("backend got union, resource authority or source credential")
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(204)
	}))
	defer backend.Close()
	wire := &csarv1.FullConfigSnapshot{PolicyVersions: config.PolicyCapabilities(), Routes: []*csarv1.RouteConfig{{Path: "/account", OriginBinding: proto.String(""), Method: "POST", TargetUrl: backend.URL, AuthValidate: &csarv1.AuthValidateConfigProto{Mode: authntokens.GrantDiscoveryV2, CredentialProfile: "document-reader", ResourceNamespace: "documents", Audiences: []string{"https://documents.example.test"}, IntrospectionEndpoint: issuer.URL, IntrospectionTls: "issuer", AccountScopeAnyOf: &configv1.AccountScopeAnyOf{PolicyVersion: 1, Scopes: []string{"facts:inspect", "documents:inspect"}}}}}}
	raw, err := proto.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	var decoded csarv1.FullConfigSnapshot
	if err := proto.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	restored := protoconv.FullSnapshotToConfig(&decoded)
	if err := restored.CheckPolicySnapshot(nil); err != nil {
		t.Fatal(err)
	}
	cfg := newTestConfig(restored.Paths)
	cfg.BackendTLSPolicies = map[string]config.BackendTLSPolicy{"issuer": {CAFile: issuerTLS.CAFile, CertFile: issuerTLS.CertFile, KeyFile: issuerTLS.KeyFile}}
	router, err := New(cfg, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer router.Close()
	request := httptest.NewRequest("POST", "/account", nil)
	request.Header.Set(gatewayctx.HeaderCsarAuthorization, "Bearer account-proof")
	request.Header.Set(gatewayctx.HeaderTenant, "forged")
	request.Header.Set(gatewayctx.HeaderAuthzResult, "allow")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, request)
	if w.Code != 204 || backendCalls != 1 || !slices.Equal(seen, []string{"facts:inspect", "documents:inspect"}) {
		t.Fatal(w.Code, w.Body.String(), seen, backendCalls)
	}
}
