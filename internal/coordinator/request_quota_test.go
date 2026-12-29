package coordinator

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/configsource"
	"github.com/ledatu/csar/internal/protoconv"
	"github.com/ledatu/csar/internal/statestore"
	csarv1 "github.com/ledatu/csar/proto/csar/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestRequestQuotaSurvivesStoreWireAndCapability(t *testing.T) {
	for _, limit := range []int{0, 20} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			budget := []config.RequestQuota{{Name: "daily", Key: "ozon:{path.cabinet}", Requests: limit, Window: config.Duration{Duration: 24 * time.Hour}}}
			cfg := &config.Config{Paths: map[string]config.PathConfig{"/report": {"get": {Backend: config.BackendConfig{TargetURL: "https://reports"}, Traffic: &config.TrafficConfig{Quotas: budget}}}}}
			entry := configsource.ConfigToRouteEntries(cfg)["GET:/report"]
			data, err := json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			var stored statestore.RouteEntry
			if err := json.Unmarshal(data, &stored); err != nil {
				t.Fatal(err)
			}
			store := statestore.NewMemoryStore()
			defer store.Close()
			if err := store.PutRoute(context.Background(), stored); err != nil {
				t.Fatal(err)
			}
			coord := New(store, newTestLogger())
			cfg.ThrottlingPolicies = map[string]config.ThrottlingPolicy{"reads": {Quotas: budget}}
			coord.SetTopLevelConfig(cfg)
			stream := &snapshotRecorder{}
			if err := coord.sendFullConfigSnapshot(stream, nil); status.Code(err) != codes.FailedPrecondition {
				t.Fatal("old router accepted request quota policy", err)
			}
			if err := coord.sendFullConfigSnapshot(stream, map[string]string{config.RequestQuotaCapability: "1"}); err != nil {
				t.Fatal(err)
			}
			bytes, err := proto.Marshal(stream.last.GetFullConfigSnapshot())
			if err != nil {
				t.Fatal(err)
			}
			var snapshot csarv1.FullConfigSnapshot
			if err := proto.Unmarshal(bytes, &snapshot); err != nil {
				t.Fatal(err)
			}
			restored := protoconv.FullSnapshotToConfig(&snapshot)
			if !reflect.DeepEqual(restored.ThrottlingPolicies["reads"].Quotas, budget) {
				t.Fatal("named policy quotas lost")
			}
			if !reflect.DeepEqual(restored.Paths["/report"]["get"].Traffic.Quotas, budget) || restored.CheckPolicySnapshot(cfg.RequiredCapabilities()) != nil {
				t.Fatal("request quota limits changed in store/wire")
			}
			stored.Route.Traffic.Quotas = nil
			cfg.Paths["/report"]["get"].Traffic.Quotas = nil
			cfg.ThrottlingPolicies = nil
			coord.SetTopLevelConfig(cfg)
			if err := store.PutRoute(context.Background(), stored); err != nil {
				t.Fatal(err)
			}
			if err := coord.sendFullConfigSnapshot(stream, nil); err != nil {
				t.Fatal(err)
			}
			restored = protoconv.FullSnapshotToConfig(stream.last.GetFullConfigSnapshot())
			if restored.Paths["/report"]["get"].Traffic.Quotas != nil || restored.CheckPolicySnapshot(cfg.RequiredCapabilities()) != nil {
				t.Fatal("explicit request quota removal not preserved")
			}
		})
	}

}

func TestSelectorSnapshotRequiresCapableReceiver(t *testing.T) {
	sel := &config.TrafficSelection{Selector: config.TrafficSelector{Scope: "path.id", Default: "base", RequirePath: map[string]string{"market": "one"}, Attribute: config.TrafficAttribute{Source: "service_observation", Name: "plan", Subject: "svc:test", MaxAge: config.Duration{Duration: time.Hour}}, Rules: []config.TrafficRule{{Priority: 4, Profile: "paid", When: config.TrafficMatch{ValueIn: []string{"PLUS"}}}}}, Limits: map[string][]int{"base": {1}, "paid": {5}}}
	traffic := &config.TrafficConfig{Selection: sel, Quotas: []config.RequestQuota{{Key: "read:{path.id}", Name: "day", Requests: 1, Window: config.Duration{Duration: time.Hour}}}, Key: "read:{path.id}", Backend: "redis", Burst: 1, RPS: 1}
	const path = "/{market}/{id}"
	cfg := &config.Config{Paths: map[string]config.PathConfig{path: {"get": {Backend: config.BackendConfig{TargetURL: "https://reports"}, Traffic: traffic, AuthValidate: &config.AuthValidateConfig{Mode: "jwt", RequiredClaims: map[string]string{"sub": "svc:test"}}}}}}
	b, err := json.Marshal(configsource.ConfigToRouteEntries(cfg)["GET:"+path])
	if err != nil {
		t.Fatal(err)
	}
	var entry statestore.RouteEntry
	if err = json.Unmarshal(b, &entry); err != nil {
		t.Fatal(err)
	}
	store := statestore.NewMemoryStore()
	defer store.Close()
	if err = store.PutRoute(t.Context(), entry); err != nil {
		t.Fatal(err)
	}
	c := New(store, newTestLogger())
	c.SetTopLevelConfig(cfg)
	stream := &snapshotRecorder{}
	caps := map[string]string{config.RequestQuotaCapability: "1"}
	if status.Code(c.sendFullConfigSnapshot(stream, caps)) != codes.FailedPrecondition {
		t.Fatal("old subscriber accepted")
	}
	caps[config.TrafficSelectorCapability] = "1"
	if err = c.sendFullConfigSnapshot(stream, caps); err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(stream.last.GetFullConfigSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var msg csarv1.FullConfigSnapshot
	if err = proto.Unmarshal(data, &msg); err != nil {
		t.Fatal(err)
	}
	got := protoconv.FullSnapshotToConfig(&msg)
	if !reflect.DeepEqual(got.Paths[path]["get"].Traffic.Selection, sel) {
		t.Fatal("lost selection")
	}
	if err = got.ValidateRequestQuotas(); err != nil {
		t.Fatal(err)
	}
	if err = got.CheckPolicySnapshot(cfg.RequiredCapabilities()); err != nil {
		t.Fatal(err)
	}
	delete(got.PolicyVersions, config.TrafficSelectorCapability)
	if got.CheckPolicySnapshot(cfg.RequiredCapabilities()) == nil {
		t.Fatal("versionless reload")
	}
}
