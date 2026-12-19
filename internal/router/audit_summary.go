package router

import (
	"slices"
	"strings"
)

func summaryAuditRoute(rt *route) bool {
	return rt.auditCapture != nil && rt.auditCapture.Response == "summary"
}

// The opt-in is protocol/service independent. Identity is established by the
// router; only a verified mTLS upstream can attest operation classifications.
func trustedSummaryAuditRoute(rt *route) bool {
	if !summaryAuditRoute(rt) {
		return false
	}
	b := rt.config.Backend
	if b.TLS == nil || b.TLS.InsecureSkipVerify || b.TLS.CAFile == "" || b.TLS.CertFile == "" || b.TLS.KeyFile == "" {
		return false
	}
	targets := slices.Clone(b.Targets)
	if b.TargetURL != "" {
		targets = append(targets, b.TargetURL)
	}
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if !strings.HasPrefix(target, "https://") {
			return false
		}
	}
	return true
}
