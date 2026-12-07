package router

import (
	"context"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ledatu/csar-core/gatewayctx"
	"github.com/ledatu/csar-core/origincontext"
	"github.com/ledatu/csar/pkg/middleware/authzmw"
)

// The proof is attribution only. The service must independently pass normal
// route authz for this same tenant before any cache or backend can serve data.
func validateOriginResource(req *http.Request) error {
	proof, present := origincontext.FromContext(req.Context())
	if !present {
		return nil
	}
	if proof.ExpiresAt == nil || !time.Now().Before(proof.ExpiresAt.Time) {
		return origincontext.ErrInvalid
	}
	if proof.Account != nil {
		if req.Context().Value(accountOriginKey{}) != true || proof.Account.Validate(proof.Origin) != nil || proof.Resource != "" || req.Header.Get(gatewayctx.HeaderTenant) != "" || proof.Sender != req.Header.Get(gatewayctx.HeaderSubject) {
			return origincontext.ErrInvalid
		}
		return nil
	}
	if req.Context().Value(accountOriginKey{}) == true {
		return origincontext.ErrInvalid
	}
	scope, ok := authzmw.ScopeFromContext(req.Context())
	if !ok || scope.Type != "tenant" || scope.ID == "" || scope.ID != proof.Resource || scope.Subject != proof.Sender || scope.Subject != req.Header.Get(gatewayctx.HeaderSubject) {
		return origincontext.ErrInvalid
	}
	return nil
}

type accountOriginKey struct{}

func withOriginBinding(req *http.Request, account bool) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), accountOriginKey{}, account))
}

// accountJSONResponse identifies the finite response negotiation already allowed
// on account routes. It never rewrites the client's Accept header or enables
// SSE-only/upgrade requests. RequestHash still bounds and authenticates the body.
func accountJSONResponse(req *http.Request) bool {
	if req.Context().Value(accountOriginKey{}) != true || req.Method != http.MethodPost || req.Header.Get("Upgrade") != "" {
		return false
	}
	contentType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || contentType != "application/json" {
		return false
	}
	for _, line := range req.Header.Values("Accept") {
		for _, offer := range strings.Split(line, ",") {
			mediaType, params, err := mime.ParseMediaType(strings.TrimSpace(offer))
			if err != nil || mediaType != "application/json" {
				continue
			}
			if q, present := params["q"]; present {
				quality, err := strconv.ParseFloat(q, 64)
				if err != nil || !(quality > 0 && quality <= 1) {
					continue
				}
			}
			return true
		}
	}
	return false
}
