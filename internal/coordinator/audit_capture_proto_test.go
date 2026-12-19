package coordinator

import (
	"context"
	"reflect"
	"testing"

	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/configsource"
	"github.com/ledatu/csar/internal/protoconv"
	"github.com/ledatu/csar/internal/statestore"
	csarv1 "github.com/ledatu/csar/proto/csar/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestAuditResponsePolicySurvivesSnapshotAndReload(t *testing.T) {
	for _, mode := range []string{"errors", "off", "summary"} {
		cfg, err := config.ParseBytes([]byte(`
listen_addr: ":8080"
audit_capture_policies:
  diagnostics:
    request: false
    response: ` + mode + `
    response_max_bytes: 1024
    include_query: false
paths:
  /report:
    get:
      x-csar-backend: {target_url: "https://example.com"}
      x-csar-audit: errors
      x-csar-audit-capture: {use: diagnostics}
`))
		if err != nil {
			t.Fatal(err)
		}
		entries := configsource.ConfigToRouteEntries(cfg)
		entry := entries["GET:/report"]
		snapshot := &csarv1.FullConfigSnapshot{
			Routes:               []*csarv1.RouteConfig{routeEntryToProto(&entry)},
			AuditCapturePolicies: auditCapturePoliciesMapToProto(cfg.AuditCapturePolicies),
		}
		data, err := proto.Marshal(snapshot)
		if err != nil {
			t.Fatal(err)
		}
		var decoded csarv1.FullConfigSnapshot
		if err := proto.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		reconstructed := protoconv.FullSnapshotToConfig(&decoded)
		if err := reconstructed.ResolvePolicies(); err != nil {
			t.Fatal(err)
		}
		want := cfg.Paths["/report"]["get"].AuditCapture
		got := reconstructed.Paths["/report"]["get"].AuditCapture
		if !reflect.DeepEqual(got, want) || got.CaptureResponseEnabled() != (mode != "off") || got.CaptureRequestEnabled() {
			t.Fatalf("response settings lost during %s snapshot: got=%+v want=%+v", mode, got, want)
		}
		// Reapplying resolution during a reload must retain explicit off and
		// must not turn a response-only policy into request capture.
		if err := reconstructed.ResolvePolicies(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(reconstructed.Paths["/report"]["get"].AuditCapture, want) {
			t.Fatal("reload changed response policy")
		}
	}
}

func TestSummaryCapabilityFailsClosed(t *testing.T) {
	cfg := &config.Config{Paths: map[string]config.PathConfig{"/custom": {"post": {Backend: config.BackendConfig{TargetURL: "https://backend.example"}, AuditCapture: &config.AuditCaptureConfig{Response: "summary"}}}}}
	active := cfg.RequiredCapabilities()
	if active[config.AuditSummaryCapability] != 1 {
		t.Fatal("required summary capability missing")
	}
	entry := configsource.ConfigToRouteEntries(cfg)["POST:/custom"]
	store := statestore.NewMemoryStore()
	defer func() { _ = store.Close() }()
	if err := store.PutRoute(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
	coord := New(store, newTestLogger())
	coord.SetTopLevelConfig(cfg)
	stream := &snapshotRecorder{}
	if status.Code(coord.sendFullConfigSnapshot(stream, nil)) != codes.FailedPrecondition {
		t.Fatal("old router received summary policy")
	}
	if err := coord.sendFullConfigSnapshot(stream, map[string]string{config.AuditSummaryCapability: "1"}); err != nil {
		t.Fatal(err)
	}
	restored := protoconv.FullSnapshotToConfig(stream.last.GetFullConfigSnapshot())
	if restored.CheckPolicySnapshot(active) != nil || restored.Paths["/custom"]["post"].AuditCapture.Response != "summary" {
		t.Fatal("policy not preserved")
	}
	restored.PolicyVersions = nil
	if restored.CheckPolicySnapshot(active) == nil {
		t.Fatal("old coordinator may silently drop policy")
	}
	cfg.Paths["/custom"]["post"] = config.RouteConfig{Backend: config.BackendConfig{TargetURL: "https://backend.example"}}
	removed := configsource.ConfigToRouteEntries(cfg)["POST:/custom"]
	if err := store.PutRoute(context.Background(), removed); err != nil {
		t.Fatal(err)
	}
	coord.SetTopLevelConfig(cfg)
	if err := coord.sendFullConfigSnapshot(stream, nil); err != nil {
		t.Fatal("explicit removal blocked", err)
	}
	restored = protoconv.FullSnapshotToConfig(stream.last.GetFullConfigSnapshot())
	if restored.CheckPolicySnapshot(active) != nil {
		t.Fatal("versioned removal cannot be accepted")
	}
}
