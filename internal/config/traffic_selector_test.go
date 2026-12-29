package config

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

func TestSelectorPriorityAndScope(t *testing.T) {
	id := uuid.NewString()
	s := TrafficSelector{Scope: "path.cabinet", Default: "basic", Attribute: TrafficAttribute{Source: "claim", Name: "tier"}, Rules: []TrafficRule{
		{Priority: 1, Profile: "paid", When: TrafficMatch{ValueIn: []string{"plus"}}},
		{Priority: 2, Profile: "basic", When: TrafficMatch{ScopeIn: []string{id}}},
	}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if s.Profile(id, "plus") != "basic" || s.Profile(uuid.NewString(), "plus") != "paid" || s.Profile(id, "") != "basic" {
		t.Fatal("wrong precedence")
	}
	s.Rules[1].Priority = 1
	if s.Validate() == nil {
		t.Fatal("ambiguous selector accepted")
	}
	s.Attribute = TrafficAttribute{}
	s.Rules = []TrafficRule{{Priority: 0, Profile: "special", When: TrafficMatch{ScopeIn: []string{id}}}}
	if s.Validate() != nil || s.Profile(id, "") != "special" || s.Profile(uuid.NewString(), "") != "basic" {
		t.Fatal("scope selection")
	}
}

func TestSelectorGuards(t *testing.T) {
	setup := func() *Config {
		base := ThrottlingPolicy{Key: "read:{path.id}", Backend: "redis", RPS: 1, Burst: 1, Quotas: []RequestQuota{{Name: "day", Key: "method:{path.id}", Window: Duration{Duration: time.Hour}, Requests: 1}}}
		high := base
		high.Quotas = append([]RequestQuota(nil), base.Quotas...)
		high.Quotas[0].Requests = 10
		auth := &AuthValidateConfig{Mode: "jwt", RequiredClaims: map[string]string{"sub": "svc:owner"}}
		s := TrafficSelector{Scope: "path.id", Default: "default", Attribute: TrafficAttribute{Source: "service_observation", Subject: "svc:owner", Name: "plan", MaxAge: Duration{Duration: time.Hour}}, Rules: []TrafficRule{{Priority: 1, Profile: "high", When: TrafficMatch{ValueIn: []string{"PLUS"}}}}}
		c := &Config{TrafficSelectors: map[string]TrafficSelector{"plan": s}, ThrottlingPolicies: map[string]ThrottlingPolicy{"a": base, "b": high}, Paths: map[string]PathConfig{}}
		for _, path := range []string{"/{id}/a", "/{id}/b"} {
			c.Paths[path] = PathConfig{"get": {AuthValidate: auth, Traffic: &TrafficConfig{Selector: "plan", Profiles: map[string]string{"default": "a", "high": "b"}}}}
		}
		return c
	}
	c := setup()
	if e := c.ResolvePolicies(); e != nil {
		t.Fatal(e)
	}
	if e := c.ValidateRequestQuotas(); e != nil {
		t.Fatal(e)
	}
	buf, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var compiled Config
	if e := yaml.Unmarshal(buf, &compiled); e != nil {
		t.Fatal(e)
	}
	if e := compiled.ValidateRequestQuotas(); e != nil {
		t.Fatal(e)
	}
	c.Paths["/{id}/a"]["get"].Traffic.Selection.Limits["high"][0]++
	if c.ValidateRequestQuotas() == nil {
		t.Fatal("divergent alias")
	}
	for name, change := range map[string]func(*Config){
		"missing":          func(c *Config) { delete(c.ThrottlingPolicies, "b") },
		"bypass":           func(c *Config) { c.Paths["/{id}/a"]["get"].Traffic.ExcludeIPs = []string{"127.0.0.1"} },
		"different_window": func(c *Config) { c.ThrottlingPolicies["b"].Quotas[0].Window.Duration = time.Minute },
		"untrusted":        func(c *Config) { c.Paths["/{id}/a"]["get"].AuthValidate.RequiredClaims["sub"] = "svc:other" },
		"capacity":         func(c *Config) { c.ThrottlingPolicies["b"].Quotas[0].Requests = 10001 },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := setup()
			change(cfg)
			if cfg.ResolvePolicies() == nil && cfg.ValidateRequestQuotas() == nil {
				t.Fatal("unsafe selector accepted")
			}
		})
	}
}

func TestSelectorRejectsUnknownCondition(t *testing.T) {
	var sel TrafficSelector
	if yaml.Unmarshal([]byte("rules: [{priority: 1, when: {scpoe_in: [unknown], value_in: [PLUS]}, profile: paid}]"), &sel) == nil {
		t.Fatal("typo widened admission")
	}
}
