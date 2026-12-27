package coordinator

import (
	"context"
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

func TestBackendTLSNameSnapshot(t *testing.T) {
	cfg, err := config.ParseBytes([]byte(`
listen_addr: ":8080"
backend_tls_policies:
  internal: {ca_file: "/ca.pem"}
paths:
  /trial:
    post:
      x-csar-backend: {target_url: "https://owner-node:8083", tls: internal, tls_server_name: owner}
`))
	if err != nil {
		t.Fatal(err)
	}
	active := cfg.RequiredCapabilities()
	if active[config.BackendTLSNameCapability] != 1 {
		t.Fatal("missing TLS identity capability")
	}
	store := statestore.NewMemoryStore()
	defer store.Close()
	if err := store.PutRoute(context.Background(), configsource.ConfigToRouteEntries(cfg)["POST:/trial"]); err != nil {
		t.Fatal(err)
	}
	coord := New(store, newTestLogger())
	coord.SetTopLevelConfig(cfg)
	stream := &snapshotRecorder{}
	if status.Code(coord.sendFullConfigSnapshot(stream, nil)) != codes.FailedPrecondition {
		t.Fatal("old client accepted")
	}
	if err := coord.sendFullConfigSnapshot(stream, map[string]string{config.BackendTLSNameCapability: "1"}); err != nil {
		t.Fatal(err)
	}
	wire, err := proto.Marshal(stream.last.GetFullConfigSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var snapshot csarv1.FullConfigSnapshot
	if err := proto.Unmarshal(wire, &snapshot); err != nil {
		t.Fatal(err)
	}
	restored := protoconv.FullSnapshotToConfig(&snapshot)
	if err := restored.CheckPolicySnapshot(active); err != nil {
		t.Fatal(err)
	}
	if err := restored.ResolvePolicies(); err != nil {
		t.Fatal(err)
	}
	b := restored.Paths["/trial"]["post"].Backend
	if b.TLSServerName != "owner" || b.TargetURL != "https://owner-node:8083" || b.TLS == nil || b.TLS.CAFile != "/ca.pem" {
		t.Fatalf("backend changed: %+v", b)
	}
	restored.PolicyVersions = nil
	if restored.CheckPolicySnapshot(active) == nil {
		t.Fatal("old coordinator accepted")
	}
}
