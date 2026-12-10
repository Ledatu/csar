package authn

import (
	"net/http"
	"time"

	"github.com/ledatu/csar-core/authntokens"
	"github.com/ledatu/csar/internal/config"
)

// A pointer distinguishes explicit inactive from a malformed missing decision.
// The embedded contract keeps strict unknown/duplicate/case checks in Core.
type accountDelegationResult struct {
	authntokens.DelegationResultV2
	Active *bool `json:"active"`
}

func (v *TokenValidator) introspectAccountScopes(r *http.Request, cfg TokenConfig, in *authntokens.DelegationRequestV2) (authntokens.DelegationResultV2, int) {
	if config.ValidateAccountScopeAnyOf(cfg.Mode, cfg.RequiredScope, cfg.AccountScopeAnyOf) != nil || in.Resource != nil {
		return authntokens.DelegationResultV2{}, 403
	}
	for _, scope := range cfg.AccountScopeAnyOf {
		in.Scope = scope
		if in.Validate() != nil {
			return authntokens.DelegationResultV2{}, 403
		}
		var wire accountDelegationResult
		if v.postIntrospection(r, cfg.Endpoint, *in, &wire) != nil {
			return authntokens.DelegationResultV2{}, 502
		}
		out := wire.DelegationResultV2
		if wire.Active == nil || out.Version != 2 {
			return authntokens.DelegationResultV2{}, 502
		}
		out.Active = *wire.Active
		if out.Active {
			if out.ValidateFor(in, time.Now()) != nil {
				return authntokens.DelegationResultV2{}, 403
			}
			return out, 0
		}
		// Only an unambiguous inactive issuer decision permits another candidate.
		if out.Purpose != "" || out.ProfileID != "" || out.ProfileRevision != 0 || out.Audience != "" || out.Scope != "" || out.Namespace != "" || out.Resource != nil || out.AuthorizedScope != nil || out.Identity != nil || !out.ExpiresAt.IsZero() || out.DelegatedToken != "" {
			return authntokens.DelegationResultV2{}, 502
		}
	}
	return authntokens.DelegationResultV2{}, 401
}
