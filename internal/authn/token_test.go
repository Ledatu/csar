package authn

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRetiredModesNeverReachIssuerOrBackend(t *testing.T) {
	for _, mode := range []string{"", "token", "mcp", "mcp-account", "delegated", "delegated-discovery"} {
		validator := NewTokenValidator(slog.Default(), http.DefaultClient)
		wrapped := validator.Wrap(TokenConfig{Mode: mode, Endpoint: "https://must-not-be-called.invalid"}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("retired credential reached backend") }))
		r := httptest.NewRequest("POST", "/rpc", nil)
		r.Header.Set("Authorization", "Bearer prior_fake")
		w := httptest.NewRecorder()
		wrapped.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Fatal(mode, w.Code)
		}
	}
}
