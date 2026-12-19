package authn

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar-core/httpx"
	"github.com/ledatu/csar/internal/config"
)

type TokenConfig struct {
	ImportedPrefix    string
	Mode              string
	Endpoint          string
	CredentialProfile string
	ResourceNamespace string
	AccountScopeAnyOf []string
	RequiredScope     string
	PlatformResource  bool
	ResourcePathParam string
	Audiences         []string
}

type TokenValidator struct {
	client *http.Client
	logger *slog.Logger
}

func NewTokenValidator(logger *slog.Logger, client *http.Client) *TokenValidator {
	return &TokenValidator{logger: logger, client: client}
}

func (v *TokenValidator) Wrap(cfg TokenConfig, next http.Handler) http.Handler {
	if cfg.AccountScopeAnyOf != nil {
		cfg.AccountScopeAnyOf = slices.Clone(cfg.AccountScopeAnyOf)
		if config.ValidateAccountScopeAnyOf(cfg.Mode, cfg.RequiredScope, cfg.AccountScopeAnyOf) != nil {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gatewayctx.StripTrusted(r.Header); rejectGrant(w, 403) })
		}
	}
	if authntokens.IsDelegationV2(cfg.Mode) {
		return v.wrapGrantV2(cfg, next)
	}
	if authntokens.IsDelegation(cfg.Mode) {
		return v.wrapGrant(cfg, next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gatewayctx.StripTrusted(r.Header)
		rejectGrant(w, http.StatusUnauthorized)
	})
}

func clearCredentials(r *http.Request) {
	r.Header.Del("Authorization")
	r.Header.Del("Cookie")
	r.Header.Del(gatewayctx.HeaderCsarAuthorization)
}

func (v *TokenValidator) postIntrospection(r *http.Request, endpoint string, payload, result any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("introspection returned HTTP %d", resp.StatusCode)
	}

	switch result.(type) {
	case *authntokens.DelegationResultV2, *accountDelegationResult:
		return httpx.ReadStrictJSON(&http.Request{Body: http.MaxBytesReader(nil, resp.Body, 16<<10)}, result)
	}
	if err := decodeTokenResponse(resp.Body, result); err != nil {
		return fmt.Errorf("decode introspection: %w", err)
	}
	return nil
}

func decodeTokenResponse(body io.Reader, result any) error {
	const limit = 16 << 10
	buf, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err != nil {
		return err
	}
	if len(buf) > limit {
		return fmt.Errorf("introspection response too large")
	}
	return json.Unmarshal(buf, result)
}
