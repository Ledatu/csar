package router

import (
	"crypto/x509"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/ledatu/csar/internal/config"
)

func TestTransportRegistry_ReusesSamePoolAndTLS(t *testing.T) {
	reg := newTransportRegistry(map[string]config.BackendPoolConfig{
		"identity-critical": {
			MaxConnsPerHost:       64,
			ResponseHeaderTimeout: config.Duration{Duration: 800 * time.Millisecond},
		},
	}, nil)

	backend := config.BackendConfig{
		TargetURL: "https://authz:9092",
		Pool:      "identity-critical",
		TLS:       &config.BackendTLSConfig{InsecureSkipVerify: true},
	}
	rt1, _, err := reg.forBackend(backend)
	if err != nil {
		t.Fatalf("forBackend #1: %v", err)
	}
	rt2, _, err := reg.forBackend(backend)
	if err != nil {
		t.Fatalf("forBackend #2: %v", err)
	}
	if rt1 != rt2 {
		t.Fatal("expected same transport for same pool/TLS tuple")
	}

	tr, ok := rt1.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", rt1)
	}
	if tr.MaxConnsPerHost != 64 {
		t.Errorf("MaxConnsPerHost = %d, want 64", tr.MaxConnsPerHost)
	}
	if tr.ResponseHeaderTimeout != 800*time.Millisecond {
		t.Errorf("ResponseHeaderTimeout = %s, want 800ms", tr.ResponseHeaderTimeout)
	}
}

func TestTransportRegistry_IsolatesDifferentPools(t *testing.T) {
	reg := newTransportRegistry(map[string]config.BackendPoolConfig{
		"identity-critical": {MaxConnsPerHost: 64},
		"external-wb":       {MaxConnsPerHost: 8},
	}, nil)

	identity, _, err := reg.forBackend(config.BackendConfig{
		TargetURL: "https://authz:9092",
		Pool:      "identity-critical",
	})
	if err != nil {
		t.Fatalf("identity forBackend: %v", err)
	}
	external, _, err := reg.forBackend(config.BackendConfig{
		TargetURL: "https://content-api.wildberries.ru",
		Pool:      "external-wb",
	})
	if err != nil {
		t.Fatalf("external forBackend: %v", err)
	}
	if identity == external {
		t.Fatal("expected different transports for different backend pools")
	}
}

func TestBackendTLSNameWithMutualTLS(t *testing.T) {
	server, tlsConfig := forwardingTLSFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Seen-SNI", r.TLS.ServerName)
		w.Header().Set("Seen-Host", r.Host)
	}))
	reg := newTransportRegistry(nil, nil)
	b := config.BackendConfig{TargetURL: server.URL, TLS: tlsConfig}
	for _, name := range []string{"owner", "wrong.example", "", "owner"} {
		b.TLSServerName = name
		rt, _, err := reg.forBackend(b)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if name == "wrong.example" {
			var mismatch x509.HostnameError
			if !errors.As(err, &mismatch) {
				t.Fatalf("expected hostname error, got %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.Header.Get("Seen-SNI") != name || resp.Header.Get("Seen-Host") != req.URL.Host {
			t.Fatalf("unexpected SNI or Host for %q: %v", name, resp.Header)
		}
	}
	if len(reg.transports) != 3 {
		t.Fatal("incorrect transport reuse across TLS identities")
	}
}
