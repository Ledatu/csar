package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/ledatu/csar-core/authntokens"
)

func accountScopeConfigYAML() string {
	s := strings.Replace(delegationV2YAML, "mode: grant-resource-v2", "mode: grant-discovery-v2", 1)
	s = strings.Replace(s, "        resource_path_param: workspace\n", "", 1)
	return strings.Replace(s, "required_scope: facts:read", "account_scope_any_of: ['facts:read', 'documents:read']", 1)
}
func TestAccountScopePolicyValidationCompileAndCapabilities(t *testing.T) {
	input := accountScopeConfigYAML()
	cfg, err := ParseBytes([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	auth := cfg.Paths["/workspaces/{workspace}/facts"]["get"].AuthValidate
	if !slices.Equal(auth.AccountScopeAnyOf, []string{"facts:read", "documents:read"}) || cfg.RequiredCapabilities()[AccountScopeAnyOfCapability] != 1 {
		t.Fatal("lost policy or preservation capability")
	}
	for _, replacement := range []string{"null", "[]", "['facts:read','facts:read']", "['invalid scope']", "['1','2','3','4','5','6','7','8','9']"} {
		if _, err := ParseBytes([]byte(strings.Replace(input, "['facts:read', 'documents:read']", replacement, 1))); err == nil {
			t.Fatal("invalid list accepted", replacement)
		}
	}
	for _, mode := range []string{"token", "jwt", "session", "select", authntokens.GrantExchange, authntokens.GrantDiscovery, authntokens.GrantResourceV2, authntokens.AccessResourceV2} {
		if _, err := ParseBytes([]byte(strings.Replace(input, "mode: grant-discovery-v2", "mode: "+mode, 1))); err == nil {
			t.Fatal("foreign mode accepted", mode)
		}
	}
	for _, scope := range []string{"facts:read", "''"} {
		if _, err := ParseBytes([]byte(strings.Replace(input, "account_scope_any_of:", "required_scope: "+scope+"\n        account_scope_any_of:", 1))); err == nil {
			t.Fatal("scope alternatives and required_scope combined")
		}
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	compiled, err := Compile(path)
	if err != nil {
		t.Fatal(err)
	}
	roundtrip, err := ParseBytes(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(roundtrip.Paths["/workspaces/{workspace}/facts"]["get"].AuthValidate.AccountScopeAnyOf, auth.AccountScopeAnyOf) {
		t.Fatal("compile dropped alternatives")
	}
	if cfg.CheckPolicySnapshot(nil) == nil {
		t.Fatal("old coordinator snapshot admitted")
	}
	cfg.PolicyVersions = PolicyCapabilities()
	if err := cfg.CheckPolicySnapshot(nil); err != nil {
		t.Fatal(err)
	}
}
func TestNamedAccountScopePolicyCopiesAndCannotOverrideSingleScope(t *testing.T) {
	c := &Config{AuthValidatePolicies: map[string]AuthValidateConfig{"account": {Mode: authntokens.GrantExchangeV2, AccountScopeAnyOf: []string{"a:read", "b:read"}}, "single": {Mode: authntokens.GrantExchangeV2, RequiredScope: "a:read"}}}
	resolved, err := c.resolveAuthValidate(AuthValidateConfig{Use: "account"}, false)
	if err != nil {
		t.Fatal(err)
	}
	resolved.AccountScopeAnyOf[0] = "changed:read"
	if c.AuthValidatePolicies["account"].AccountScopeAnyOf[0] != "a:read" {
		t.Fatal("policy list aliased")
	}
	if !c.AuthValidateNeedsAccountScopeAnyOf(&AuthValidateConfig{Mode: "select", Methods: []AuthValidateConfig{{Use: "account"}}}) {
		t.Fatal("named selected policy lost capability")
	}
	result, err := c.resolveAuthValidate(AuthValidateConfig{Use: "single", AccountScopeAnyOf: []string{"b:read"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if ValidateAccountScopeAnyOf(result.Mode, result.RequiredScope, result.AccountScopeAnyOf) == nil {
		t.Fatal("named required_scope silently erased")
	}
}
func TestAccountScopeSchemaRestrictsPresenceModeAndBounds(t *testing.T) {
	raw, err := os.ReadFile("../../csar.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var root jsonschema.Schema
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	schema, err := (&jsonschema.Schema{Defs: root.Defs, Ref: "#/$defs/AuthValidateConfigObject"}).Resolve(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		input string
		valid bool
	}{{`{"mode":"grant-exchange-v2","account_scope_any_of":["a:read"]}`, true}, {`{"mode":"grant-discovery-v2","account_scope_any_of":["a:read","b:read"]}`, true}, {`{"mode":"token","account_scope_any_of":["a:read"]}`, false}, {`{"mode":"grant-exchange-v2","required_scope":"a:read","account_scope_any_of":["a:read"]}`, false}, {`{"mode":"grant-exchange-v2","account_scope_any_of":[]}`, false}, {`{"mode":"grant-exchange-v2","account_scope_any_of":["a:read","a:read"]}`, false}} {
		var value any
		if err := json.Unmarshal([]byte(tc.input), &value); err != nil {
			t.Fatal(err)
		}
		if (schema.Validate(value) == nil) != tc.valid {
			t.Fatal(tc.input)
		}
	}
}
