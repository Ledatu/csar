package config

import (
	"bytes"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
)

// TrafficSelector selects a capacity vector. It never changes credentials,
// route authorization, the pacing key, or the identity of a rolling window.
type TrafficSelector struct {
	Scope       string            `yaml:"scope" json:"scope"`
	RequirePath map[string]string `yaml:"require_path,omitempty" json:"require_path,omitempty"`
	Attribute   TrafficAttribute  `yaml:"attribute,omitempty" json:"attribute,omitempty"`
	Default     string            `yaml:"default" json:"default"`
	Rules       []TrafficRule     `yaml:"rules" json:"rules"`
}
type TrafficAttribute struct {
	Source  string   `yaml:"source" json:"source"`
	Name    string   `yaml:"name" json:"name"`
	Subject string   `yaml:"subject,omitempty" json:"subject,omitempty"`
	MaxAge  Duration `yaml:"max_age,omitempty" json:"max_age,omitempty"`
}
type TrafficRule struct {
	Priority int          `yaml:"priority" json:"priority"`
	When     TrafficMatch `yaml:"when" json:"when"`
	Profile  string       `yaml:"profile" json:"profile"`
}
type TrafficMatch struct {
	ScopeIn []string `yaml:"scope_in,omitempty" json:"scope_in,omitempty"`
	ValueIn []string `yaml:"value_in,omitempty" json:"value_in,omitempty"`
}

// TrafficSelection is self-contained after compilation for route snapshots.
type TrafficSelection struct {
	Selector TrafficSelector  `yaml:"selector" json:"selector"`
	Limits   map[string][]int `yaml:"limits" json:"limits"`
}

var selectorName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,95}$`)

func (s TrafficSelector) Validate() error {
	if !strings.HasPrefix(s.Scope, "path.") || !selectorName.MatchString(s.Scope[5:]) || !selectorName.MatchString(s.Default) || len(s.Rules) == 0 || len(s.Rules) > 64 {
		return fmt.Errorf("invalid selector scope, default or rule count")
	}
	for k, v := range s.RequirePath {
		if !selectorName.MatchString(k) || !selectorName.MatchString(v) {
			return fmt.Errorf("invalid path constraint")
		}
	}
	a := s.Attribute
	switch a.Source {
	case "service_observation":
		if a.Subject == "svc:" || !strings.HasPrefix(a.Subject, "svc:") || !selectorName.MatchString(a.Subject) || !selectorName.MatchString(a.Name) || a.MaxAge.Duration < time.Second || a.MaxAge.Duration > 24*time.Hour {
			return fmt.Errorf("invalid observation source")
		}
	case "claim":
		if !selectorName.MatchString(a.Name) || a.Subject != "" || a.MaxAge.Duration != 0 {
			return fmt.Errorf("invalid claim source")
		}
	case "":
		if a != (TrafficAttribute{}) {
			return fmt.Errorf("missing selector source")
		}
	default:
		return fmt.Errorf("unknown selector source")
	}
	priorities := map[int]bool{}
	for _, r := range s.Rules {
		m := r.When
		if !selectorName.MatchString(r.Profile) || r.Priority < 0 || r.Priority > 1000000 || priorities[r.Priority] || len(m.ScopeIn)+len(m.ValueIn) == 0 || len(m.ScopeIn)+len(m.ValueIn) > 1024 {
			return fmt.Errorf("invalid or ambiguous selector rule")
		}
		priorities[r.Priority] = true
		if (len(m.ValueIn) > 0 && a.Source == "") || (a.Source != "" && len(m.ValueIn) == 0 && r.Profile != s.Default) {
			return fmt.Errorf("attribute required for profile")
		}
		for _, id := range m.ScopeIn {
			if !CanonicalTrafficScope(id) {
				return fmt.Errorf("invalid scope ID")
			}
		}
		for _, value := range m.ValueIn {
			if !selectorName.MatchString(value) {
				return fmt.Errorf("invalid attribute value")
			}
		}
	}
	return nil
}
func ValidTrafficValue(value string) bool { return selectorName.MatchString(value) }
func CanonicalTrafficScope(id string) bool {
	v, err := uuid.Parse(id)
	return err == nil && v != uuid.Nil && id == v.String()
}
func (s TrafficSelector) Profile(scope, value string) string {
	profile, best := s.Default, -1
	for _, r := range s.Rules {
		m := r.When
		if r.Priority > best && (len(m.ScopeIn) == 0 || slices.Contains(m.ScopeIn, scope)) && (len(m.ValueIn) == 0 || slices.Contains(m.ValueIn, value)) {
			profile, best = r.Profile, r.Priority
		}
	}
	return profile
}

func (c *Config) resolveSelection(t *TrafficConfig) error {
	s, ok := c.TrafficSelectors[t.Selector]
	if !ok || !reflect.DeepEqual(*t, TrafficConfig{Selector: t.Selector, Profiles: t.Profiles}) {
		return fmt.Errorf("unknown selector or mixed inline options")
	}
	base, ok := c.ThrottlingPolicies[t.Profiles[s.Default]]
	if !ok || len(base.Quotas) == 0 {
		return fmt.Errorf("selector requires default rolling policy")
	}
	sel := &TrafficSelection{Selector: s, Limits: map[string][]int{}}
	for profile, name := range t.Profiles {
		p, ok := c.ThrottlingPolicies[name]
		if !ok || len(p.Quotas) != len(base.Quotas) {
			return fmt.Errorf("missing or incompatible selector policy %q", name)
		}
		for i, q := range p.Quotas {
			sel.Limits[profile] = append(sel.Limits[profile], q.Requests)
			if q.Name != base.Quotas[i].Name || q.Key != base.Quotas[i].Key || q.Window != base.Quotas[i].Window {
				return fmt.Errorf("selector changes quota identity")
			}
		}
		p.Quotas = base.Quotas
		if !reflect.DeepEqual(p, base) {
			return fmt.Errorf("selector changes pacing or bypass settings")
		}
	}
	*t = TrafficConfig{Use: t.Profiles[s.Default], Selection: sel}
	return nil
}

func (t *TrafficConfig) validateSelection(path string, auth *AuthValidateConfig) error {
	if t.Selector != "" || t.Profiles != nil {
		return fmt.Errorf("unresolved traffic selector")
	}
	sel := t.Selection
	if sel == nil {
		return nil
	}
	s := sel.Selector
	if err := s.Validate(); err != nil {
		return err
	}
	if auth == nil || auth.Mode != "jwt" || (s.Attribute.Source == "service_observation" && auth.RequiredClaims["sub"] != s.Attribute.Subject) {
		return fmt.Errorf("selector requires matching JWT source")
	}
	if !strings.Contains(path, "{"+s.Scope[5:]+"}") || len(t.Quotas) == 0 {
		return fmt.Errorf("missing selector scope or quotas")
	}
	for k := range s.RequirePath {
		if !strings.Contains(path, "{"+k+"}") && !strings.Contains(path, "{"+k+":") {
			return fmt.Errorf("missing selector path constraint")
		}
	}
	for _, key := range []string{t.Key, t.Quotas[0].Key} {
		if !strings.Contains(key, "{"+s.Scope+"}") || strings.ContainsAny(strings.ReplaceAll(key, "{"+s.Scope+"}", ""), "{}") {
			return fmt.Errorf("selector keys must use only the selected scope")
		}
	}
	profiles := map[string]bool{s.Default: true}
	for _, r := range s.Rules {
		profiles[r.Profile] = true
	}
	if len(profiles) != len(sel.Limits) {
		return fmt.Errorf("unused or missing profile")
	}
	for p := range profiles {
		v := sel.Limits[p]
		if len(v) != len(t.Quotas) {
			return fmt.Errorf("incomplete profile %s", p)
		}
		for i, n := range v {
			if n < t.Quotas[i].Requests || n > 10000 || p == s.Default && n != t.Quotas[i].Requests {
				return fmt.Errorf("invalid capacity for %s", p)
			}
		}
	}
	return nil
}

type quotaDefinition struct {
	Quota      RequestQuota
	Selector   *TrafficSelector
	Capacities map[string]int
}

func (t *TrafficConfig) definition(i int) quotaDefinition {
	d := quotaDefinition{Quota: t.Quotas[i]}
	if sel := t.Selection; sel != nil {
		d.Selector = &sel.Selector
		d.Capacities = map[string]int{}
		for p, values := range sel.Limits {
			d.Capacities[p] = values[i]
		}
	}
	return d
}

// Do not let a typo silently drop a condition and broaden admission.
func (s *TrafficSelector) UnmarshalYAML(node *yaml.Node) error {
	type plain TrafficSelector
	buf, err := yaml.Marshal(node)
	if err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(buf))
	d.KnownFields(true)
	return d.Decode((*plain)(s))
}
