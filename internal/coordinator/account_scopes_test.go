package coordinator

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/ledatu/csar-core/authntokens"
	configv1 "github.com/ledatu/csar-proto/csar/config/v1"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/configsource"
	"github.com/ledatu/csar/internal/protoconv"
	"github.com/ledatu/csar/internal/statestore"
	csarv1 "github.com/ledatu/csar/proto/csar/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestAccountScopeAlternativesRequireBothReceiversAndPreserveWire(t *testing.T) {
	for _, mode := range []string{authntokens.GrantExchangeV2, authntokens.GrantDiscoveryV2} {
		t.Run(mode, func(t *testing.T) {
			a := &config.AuthValidateConfig{Mode: mode, CredentialProfile: "facts", ResourceNamespace: "workspace", AccountScopeAnyOf: []string{"facts:read", "documents:read"}, Audiences: []string{"https://facts.test"}}
			cfg := &config.Config{Paths: map[string]config.PathConfig{"/account": {"post": {Backend: config.BackendConfig{TargetURL: "https://facts.test"}, AuthValidate: a}}}}
			entry := configsource.ConfigToRouteEntries(cfg)["POST:/account"]
			raw, err := json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			var stored statestore.RouteEntry
			if err := json.Unmarshal(raw, &stored); err != nil {
				t.Fatal(err)
			}
			store := statestore.NewMemoryStore()
			defer store.Close()
			if err := store.PutRoute(context.Background(), stored); err != nil {
				t.Fatal(err)
			}
			coord := New(store, newTestLogger())
			coord.SetTopLevelConfig(cfg)
			for _, metadata := range []map[string]string{nil, {config.DelegationV2Capability: "2"}, {config.DelegationV2Capability: "2", config.AccountScopeAnyOfCapability: "0"}, {config.DelegationV2Capability: "2", config.AccountScopeAnyOfCapability: "2"}} {
				stream := &snapshotRecorder{}
				if err := coord.sendFullConfigSnapshot(stream, metadata); status.Code(err) != codes.FailedPrecondition || stream.last != nil {
					t.Fatal("unsupported receiver got policy", err)
				}
			}
			stream := &snapshotRecorder{}
			metadata := map[string]string{config.DelegationV2Capability: "2", config.AccountScopeAnyOfCapability: "1"}
			if err := coord.sendFullConfigSnapshot(stream, metadata); err != nil {
				t.Fatal(err)
			}
			raw, err = proto.Marshal(stream.last.GetFullConfigSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			var wire csarv1.FullConfigSnapshot
			if err := proto.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			restored := protoconv.FullSnapshotToConfig(&wire)
			got := restored.Paths["/account"]["post"].AuthValidate
			if !slices.Equal(got.AccountScopeAnyOf, a.AccountScopeAnyOf) || got.RequiredScope != "" || got.ValidateDelegationV2("/account") != nil || restored.CheckPolicySnapshot(cfg.RequiredCapabilities()) != nil {
				t.Fatal("transport changed admission policy")
			}
			pb := wire.Routes[0].AuthValidate
			if f := pb.ProtoReflect().Descriptor().Fields().ByName("account_scope_any_of"); f == nil || f.Number() != 25 {
				t.Fatal("new field must be append-only tag25")
			}
			for _, policy := range []*configv1.AccountScopeAnyOf{nil, {PolicyVersion: 1}, {PolicyVersion: 0, Scopes: a.AccountScopeAnyOf}, {PolicyVersion: 2, Scopes: a.AccountScopeAnyOf}} {
				damaged := proto.Clone(&wire).(*csarv1.FullConfigSnapshot)
				damaged.Routes[0].AuthValidate.AccountScopeAnyOf = policy
				invalid := protoconv.FullSnapshotToConfig(damaged).Paths["/account"]["post"].AuthValidate
				if invalid.ValidateDelegationV2("/account") == nil {
					t.Fatal("field/version loss silently became single-scope authority", policy)
				}
			}
			restored.PolicyVersions = nil
			if restored.CheckPolicySnapshot(cfg.RequiredCapabilities()) == nil {
				t.Fatal("old coordinator snapshot accepted")
			}
			a.AccountScopeAnyOf = nil
			a.RequiredScope = "facts:read"
			if err := store.PutRoute(context.Background(), configsource.ConfigToRouteEntries(cfg)["POST:/account"]); err != nil {
				t.Fatal(err)
			}
			coord.SetTopLevelConfig(cfg)
			if err := coord.sendFullConfigSnapshot(stream, map[string]string{config.DelegationV2Capability: "2"}); err != nil {
				t.Fatal("old single scope now requires new capability", err)
			}
			removed := protoconv.FullSnapshotToConfig(stream.last.GetFullConfigSnapshot())
			if removed.CheckPolicySnapshot(map[string]uint32{config.AccountScopeAnyOfCapability: 1}) != nil || removed.Paths["/account"]["post"].AuthValidate.AccountScopeAnyOf != nil {
				t.Fatal("versioned explicit removal lost")
			}
		})
	}
}
