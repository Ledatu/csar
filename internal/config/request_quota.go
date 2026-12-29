package config

import (
	"fmt"
	"reflect"

	"github.com/ledatu/csar/internal/requestquota"
)

// RequestQuota is an additional rolling request cap, independent of GCRA burst.
// Name and Key stay stable across reloads so limit changes retain spent attempts.
type RequestQuota struct {
	Name     string   `yaml:"name" json:"name"`
	Key      string   `yaml:"key" json:"key"`
	Requests int      `yaml:"requests" json:"requests"`
	Window   Duration `yaml:"window" json:"window"`
}

func (c *Config) ValidateRequestQuotas() error {
	seen := map[string]quotaDefinition{}
	for path, methods := range c.Paths {
		for method := range methods {
			t := methods[method].Traffic
			if t == nil {
				continue
			}
			if err := t.validateSelection(path, methods[method].AuthValidate); err != nil {
				return fmt.Errorf("%s %s: %w", method, path, err)
			}
			if len(t.Quotas) == 0 {
				continue
			}
			if t.Backend != "redis" || t.Key == "" || len(t.VIPOverrides) > 0 || len(t.ExcludeIPs) > 0 {
				return fmt.Errorf("route %s %s: request quotas require dynamic Redis admission without bypasses", method, path)
			}
			if err := requestquota.ValidateWait(t.MaxWait.Duration); err != nil {
				return fmt.Errorf("route %s %s: %w", method, path, err)
			}
			route := methods[method]
			if route.OrdinaryRetryEnabled() {
				return fmt.Errorf("route %s %s: request quotas require a single upstream attempt", method, path)
			}
			if route.TransparentRetryEnabled() {
				return fmt.Errorf("route %s %s: request quotas forbid transparent retries", method, path)
			}
			policies := make([]requestquota.Policy, len(t.Quotas))
			for i, q := range t.Quotas {
				policies[i] = requestquota.Policy{Name: q.Name, Key: q.Key, Requests: q.Requests, Window: q.Window.Duration}
			}
			if err := requestquota.Validate(policies); err != nil {
				return fmt.Errorf("route %s %s: %w", method, path, err)
			}
			for i, q := range t.Quotas {
				d := t.definition(i)
				if prior, ok := seen[q.Name]; ok && !reflect.DeepEqual(prior, d) {
					return fmt.Errorf("request quota %s has conflicting limits", q.Name)
				}
				seen[q.Name] = d
			}
		}
	}
	return nil
}
