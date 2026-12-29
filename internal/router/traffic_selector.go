package router

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ledatu/csar-core/caller"
	"github.com/ledatu/csar/internal/authn"
	"github.com/ledatu/csar/internal/config"
	"github.com/ledatu/csar/internal/requestquota"
	"github.com/ledatu/csar/internal/throttle"
	"github.com/ledatu/csar/pkg/middleware/authzmw"
)

type observationKey struct{}

var errTrafficScope = errors.New("invalid traffic observation or scope")

func consumeObservation(req *http.Request, t *config.TrafficConfig) *http.Request {
	values := req.Header.Values(requestquota.ObservationHeader)
	req.Header.Del(requestquota.ObservationHeader)
	if len(values) == 0 || t == nil || t.Selection == nil {
		return req
	}
	raw := ""
	if len(values) == 1 && len(values[0]) <= 512 {
		raw = values[0]
	}
	return req.WithContext(context.WithValue(req.Context(), observationKey{}, raw))
}

func trafficContext(ctx context.Context, sel *config.TrafficSelection) (context.Context, error) {
	s := sel.Selector
	vars := authzmw.PathVarsFromContext(ctx)
	scope := vars[strings.TrimPrefix(s.Scope, "path.")]
	if !config.CanonicalTrafficScope(scope) {
		return ctx, errTrafficScope
	}
	for name, want := range s.RequirePath {
		if vars[name] != want {
			return ctx, errTrafficScope
		}
	}
	a := s.Attribute
	var decision throttle.Selection
	switch a.Source {
	case "claim":
		decision.Value = authn.VerifiedStringClaim(ctx, a.Name)
	case "service_observation":
		raw, present := ctx.Value(observationKey{}).(string)
		src, ok := authn.SourceFromContext(ctx)
		if !present || !ok || src.Caller.CallerKind != caller.Service || src.Caller.CredentialKind != caller.STS || src.Caller.CallerID != a.Subject || src.Caller.EffectiveSubject != a.Subject || !time.Now().Before(src.ValidUntil) {
			return ctx, nil
		}
		// v1|attribute|cabinet UUID|observed unix milliseconds|revision UUID|enum
		fields := strings.Split(raw, "|")
		if len(fields) != 6 || fields[0] != "v1" || fields[1] != a.Name || fields[2] != scope || !config.CanonicalTrafficScope(fields[4]) || !config.ValidTrafficValue(fields[5]) {
			return ctx, errTrafficScope
		}
		at, err := strconv.ParseInt(fields[3], 10, 64)
		if err != nil || at <= 0 || at > 1<<53 || strconv.FormatInt(at, 10) != fields[3] {
			return ctx, errTrafficScope
		}
		decision = throttle.Selection{Attribute: a.Name, ObservedAt: at, Value: fields[5], MaxAge: a.MaxAge.Duration}
	}
	decision.Capacities = sel.Limits[s.Profile(scope, decision.Value)]
	return throttle.WithSelection(ctx, decision), nil
}
