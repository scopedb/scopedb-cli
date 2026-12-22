// Copyright 2026 ScopeDB, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package command

import (
	"encoding/json"
	"testing"

	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/stretchr/testify/require"
)

func bodyWire(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var wire map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &wire))
	return wire
}

func TestOIDCProviderCreate(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "provider", "create", "raft",
		"--issuer", "https://api.raft.build/oidc/team", "--audience", "scopedb", "--audience", "other")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	for _, header := range []string{"NAME", "ISSUER", "AUDIENCES", "TYPE"} {
		require.Contains(t, out, header)
	}
	require.Regexp(t, `raft[^\n]*https://api\.raft\.build/oidc/team[^\n]*scopedb,other[^\n]*custom`, out)
	require.Len(t, fake.WorkloadIdentityProviderRequests, 1)
	require.Len(t, fake.WorkloadIdentityProviderRequestBodies, 1)
	wire := bodyWire(t, fake.WorkloadIdentityProviderRequestBodies[0])
	require.ElementsMatch(t, []string{"name", "issuer", "audiences"}, mapKeys(wire))
	require.JSONEq(t, `"raft"`, string(wire["name"]))
	require.JSONEq(t, `"https://api.raft.build/oidc/team"`, string(wire["issuer"]))
	require.JSONEq(t, `["scopedb","other"]`, string(wire["audiences"]))

	fake.WorkloadIdentityProviderCreateResponse = &controlplane.WorkloadIdentityProvider{
		Name: "raft", Issuer: "https://issuer.example.com", Audience: "https://oauth.example.com",
		Audiences: []string{"https://oauth.example.com"}, Custom: true,
	}
	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "provider", "create", "raft",
		"--issuer", "https://issuer.example.com", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	require.JSONEq(t, `{"name":"raft","issuer":"https://issuer.example.com","audience":"https://oauth.example.com","audiences":["https://oauth.example.com"],"custom":true}`, out)
	require.Len(t, fake.WorkloadIdentityProviderRequestBodies, 2)
	wire = bodyWire(t, fake.WorkloadIdentityProviderRequestBodies[1])
	require.ElementsMatch(t, []string{"name", "issuer"}, mapKeys(wire))
	require.NotContains(t, string(fake.WorkloadIdentityProviderRequestBodies[1]), "audiences")
}

func TestOIDCTrustPolicyCreate(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	saveStoredLogin(t, store, fake.URL, "ws-1")
	permissions := `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"table","database":"scopedb","schema":"public","name":"events"}]}]}`

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "create", "reader",
		"--issuer", "https://issuer.example.com", "--subject", "repo:acme/app",
		"--required-claim", "environment=production", "--required-claim", "ref=refs/heads/main",
		"--permissions", permissions)
	require.NoError(t, err)
	require.Contains(t, diagnostics, "Created OIDC trust policy reader (wli-new).")
	for _, value := range []string{
		"FIELD", "VALUE", "Name", "reader", "ID", "wli-new", "Issuer", "https://issuer.example.com",
		"Audience", "scopedb", "Subject", "repo:acme/app", "Required claims",
		"environment=production,ref=refs/heads/main", "Created by", "owner@example.com",
	} {
		require.Contains(t, out, value)
	}
	require.JSONEq(t, permissions, permissionsBlock(t, out))

	require.Len(t, fake.WorkloadIdentityRequestBodies, 1)
	wire := bodyWire(t, fake.WorkloadIdentityRequestBodies[0])
	require.ElementsMatch(t, []string{"name", "issuer", "subject", "required_claims", "permissions"}, mapKeys(wire))
	require.JSONEq(t, `"reader"`, string(wire["name"]))
	require.JSONEq(t, `"https://issuer.example.com"`, string(wire["issuer"]))
	require.JSONEq(t, `"repo:acme/app"`, string(wire["subject"]))
	require.JSONEq(t, `{"environment":"production","ref":"refs/heads/main"}`, string(wire["required_claims"]))
	require.JSONEq(t, permissions, string(wire["permissions"]))

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "create", "open",
		"--issuer", "https://issuer.example.com", "--subject", "repo:acme/open", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var created map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &created))
	require.Equal(t, "wli-new", created["id"])
	require.Equal(t, "open", created["name"])
	require.Equal(t, "https://issuer.example.com", created["issuer"])
	require.Equal(t, "repo:acme/open", created["subject"])
	require.NotContains(t, created, "permissions")
	require.Len(t, fake.WorkloadIdentityRequestBodies, 2)
	wire = bodyWire(t, fake.WorkloadIdentityRequestBodies[1])
	require.ElementsMatch(t, []string{"name", "issuer", "subject", "required_claims"}, mapKeys(wire))
	require.JSONEq(t, `{}`, string(wire["required_claims"]))
	require.NotContains(t, string(fake.WorkloadIdentityRequestBodies[1]), "permissions")

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "create", "unrestricted",
		"--issuer", "https://issuer.example.com", "--subject", "repo:acme/unrestricted")
	require.NoError(t, err)
	require.Contains(t, diagnostics, "Created OIDC trust policy unrestricted (wli-new).")
	require.Contains(t, out, "Permissions:\n    unrestricted\n")
	require.Regexp(t, `Required claims[^\n]*-`, out)
}

func TestOIDCProviderCreateValidation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		wantMessage string
	}{
		{name: "empty name", args: []string{"oidc", "provider", "create", " ", "--issuer", "https://issuer.example.com"}, wantMessage: "OIDC provider name must not be empty"},
		{name: "missing issuer", args: []string{"oidc", "provider", "create", "raft"}, wantMessage: "--issuer is required"},
		{name: "empty issuer", args: []string{"oidc", "provider", "create", "raft", "--issuer", "  "}, wantMessage: "--issuer is required"},
		{name: "invalid format", args: []string{"oidc", "provider", "create", "raft", "--issuer", "https://issuer.example.com", "--format", "yaml"}, wantMessage: "unsupported format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			saveStoredLogin(t, store, fake.URL, "ws-1")
			_, _, err := runCommand(t, append([]string{"--control-url", fake.URL}, tc.args...)...)
			require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
			require.Contains(t, clierror.Render(err), tc.wantMessage)
			require.Empty(t, fake.WorkloadIdentityProviderRequests)
		})
	}
}

func TestOIDCTrustPolicyCreateValidation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		flags       []string
		wantMessage string
	}{
		{name: "empty name", flags: []string{" ", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app"}, wantMessage: "OIDC trust policy name must not be empty"},
		{name: "missing issuer", flags: []string{"ci", "--subject", "repo:acme/app"}, wantMessage: "--issuer is required"},
		{name: "missing subject", flags: []string{"ci", "--issuer", "https://issuer.example.com"}, wantMessage: "--subject is required"},
		{name: "invalid format", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--format", "yaml"}, wantMessage: "unsupported format"},
		{name: "claim missing equals", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--required-claim", "environment"}, wantMessage: "--required-claim must use key=value"},
		{name: "claim empty key", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--required-claim", "=production"}, wantMessage: "--required-claim must use key=value"},
		{name: "claim padded key", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--required-claim", " environment=production"}, wantMessage: "must not have leading or trailing whitespace"},
		{name: "duplicate claim", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--required-claim", "environment=production", "--required-claim", "environment=staging"}, wantMessage: `--required-claim "environment" was specified more than once`},
		{name: "not json permissions", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--permissions", "not-json"}, wantMessage: `--permissions must be a JSON object with a "rules" array`},
		{name: "legacy permissions array", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--permissions", `[{"resource":"table"}]`}, wantMessage: `--permissions must be a JSON object with a "rules" array`},
		{name: "permissions missing rules", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--permissions", `{}`}, wantMessage: `--permissions must be a JSON object with a "rules" array`},
		{name: "permissions null rules", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--permissions", `{"rules":null}`}, wantMessage: `--permissions must be a JSON object with a "rules" array`},
		{name: "permissions whitespace", flags: []string{"ci", "--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--permissions", " "}, wantMessage: `--permissions must be a JSON object with a "rules" array`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			saveStoredLogin(t, store, fake.URL, "ws-1")
			args := append([]string{"--control-url", fake.URL, "oidc", "trust-policy", "create"}, tc.flags...)
			_, _, err := runCommand(t, args...)
			require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
			require.Contains(t, clierror.Render(err), tc.wantMessage)
			require.Empty(t, fake.WorkloadIdentityRequests)
		})
	}
}

func TestOIDCProviderCreateAPIErrors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		message     string
		requestID   string
		wantCode    int
		wantMessage string
	}{
		{name: "invalid issuer", status: 400, message: "the issuer does not serve a usable OpenID configuration", requestID: "req-provider-400", wantCode: clierror.ExitGeneral, wantMessage: "the issuer does not serve a usable OpenID configuration"},
		{name: "already exists", status: 409, message: "a custom provider with that issuer already exists", requestID: "req-provider-409", wantCode: clierror.ExitGeneral, wantMessage: "a custom provider with that issuer already exists"},
		{name: "provider limit", status: 409, message: "at most 5 custom providers are allowed per workspace", wantCode: clierror.ExitGeneral, wantMessage: "at most 5 custom providers are allowed per workspace"},
		{name: "non-owner", status: 403, message: "forbidden", requestID: "req-provider-403", wantCode: clierror.ExitAuth, wantMessage: "forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.WorkloadIdentityProviderCreateFailure = &fakeFailure{Status: tc.status, Message: tc.message, RequestID: tc.requestID}
			saveStoredLogin(t, store, fake.URL, "ws-1")
			out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "provider", "create", "raft", "--issuer", "https://issuer.example.com")
			require.Equal(t, tc.wantCode, clierror.ExitCode(err))
			rendered := clierror.Render(err)
			require.Contains(t, rendered, tc.wantMessage)
			if tc.requestID != "" {
				require.Contains(t, rendered, "Request ID: "+tc.requestID)
			}
			require.Empty(t, out)
			require.Empty(t, diagnostics)
		})
	}
}

func TestOIDCTrustPolicyCreateAPIErrors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		status      int
		message     string
		requestID   string
		wantCode    int
		wantMessage string
	}{
		{name: "invalid request", status: 400, message: "unknown workload identity provider", requestID: "req-policy-400", wantCode: clierror.ExitGeneral, wantMessage: "unknown workload identity provider"},
		{name: "already exists", status: 409, message: "a workload identity with that name or subject already exists", requestID: "req-policy-409", wantCode: clierror.ExitGeneral, wantMessage: "a workload identity with that name or subject already exists"},
		{name: "policy limit", status: 409, message: "at most 20 workload identities are allowed per workspace", wantCode: clierror.ExitGeneral, wantMessage: "at most 20 workload identities are allowed per workspace"},
		{name: "non-owner", status: 403, message: "forbidden", requestID: "req-policy-403", wantCode: clierror.ExitAuth, wantMessage: "forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.WorkloadIdentityCreateFailure = &fakeFailure{Status: tc.status, Message: tc.message, RequestID: tc.requestID}
			saveStoredLogin(t, store, fake.URL, "ws-1")
			out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "create", "ci",
				"--issuer", "https://issuer.example.com", "--subject", "repo:acme/app", "--permissions", `{"rules":[]}`)
			require.Equal(t, tc.wantCode, clierror.ExitCode(err))
			rendered := clierror.Render(err)
			require.Contains(t, rendered, tc.wantMessage)
			if tc.requestID != "" {
				require.Contains(t, rendered, "Request ID: "+tc.requestID)
			}
			require.Empty(t, out)
			require.Empty(t, diagnostics)
		})
	}
}

func mapKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	return keys
}
