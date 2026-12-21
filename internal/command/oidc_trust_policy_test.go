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
	"regexp"
	"testing"
	"time"

	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/stretchr/testify/require"
)

func TestOIDCTrustPolicyListPermissionsSummary(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	oneRule := `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"table","database":"scopedb","schema":"public","name":"events"}]}]}`
	twoRules := `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"catalog"}]},{"effect":"deny","actions":["data:delete"],"resources":[{"type":"catalog"}]}]}`
	legacy := `[{"resource":"table"}]`
	lastExchanged := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)
	fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{
		{ID: "wli-open", Name: "open", Issuer: "https://issuer.example.com", Subject: "repo:acme/open"},
		{ID: "wli-deny", Name: "deny", Issuer: "https://issuer.example.com", Subject: "repo:acme/deny", Permissions: json.RawMessage(`{"rules":[]}`)},
		{ID: "wli-one", Name: "one", Issuer: "https://issuer.example.com", Subject: "repo:acme/one", Permissions: json.RawMessage(oneRule), LastExchangedAt: &lastExchanged},
		{ID: "wli-two", Name: "two", Issuer: "https://issuer.example.com", Subject: "repo:acme/two", Permissions: json.RawMessage(twoRules)},
		{ID: "wli-legacy", Name: "legacy", Issuer: "https://issuer.example.com", Subject: "repo:acme/legacy", Permissions: json.RawMessage(legacy)},
		{ID: "wli-null", Name: "null-policy", Issuer: "https://issuer.example.com", Subject: "repo:acme/null", Permissions: json.RawMessage(`null`)},
		{ID: "wli-bad", Name: "bad-rules", Issuer: "https://issuer.example.com", Subject: "repo:acme/bad", Permissions: json.RawMessage(`{"rules":{}}`)},
	}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommandWith(t, Dependencies{
		IsErrorTerminal: func() bool { return false },
	}, "--control-url", fake.URL, "oidc", "trust-policy", "list")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	for _, header := range []string{"NAME", "ID", "ISSUER", "SUBJECT", "PERMISSIONS", "LAST EXCHANGED"} {
		require.Contains(t, out, header)
	}
	for _, tc := range []struct {
		name    string
		summary string
	}{
		{"open", "unrestricted"},
		{"deny", "deny all"},
		{"one", "1 rule"},
		{"two", "2 rules"},
		{"legacy", "invalid"},
		{"null-policy", "invalid"},
		{"bad-rules", "invalid"},
	} {
		require.Regexp(t, regexp.QuoteMeta(tc.name)+`[^\n]*`+regexp.QuoteMeta(tc.summary), out)
	}
	require.Regexp(t, `one[^\n]*`+regexp.QuoteMeta(lastExchanged.Format(time.RFC3339)), out)

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "list", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var items []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &items))
	require.Len(t, items, 7)
	require.NotContains(t, items[0], "permissions")
	require.NotContains(t, items[0], "required_claims")
	require.Equal(t, []any{map[string]any{"resource": "table"}}, items[4]["permissions"])
	require.Contains(t, items[5], "permissions")
	require.Nil(t, items[5]["permissions"])
}

func TestOIDCTrustPolicyListPermissionsHint(t *testing.T) {
	const hint = "Run 'scope oidc trust-policy get <id>' to inspect full permissions, or use '--format json'."
	restricted := controlplane.WorkloadIdentityPolicy{ID: "wli-1", Name: "restricted", Permissions: json.RawMessage(`{"rules":[{"effect":"allow"}]}`)}
	invalid := controlplane.WorkloadIdentityPolicy{ID: "wli-1", Name: "legacy", Permissions: json.RawMessage(`[{"resource":"table"}]`)}
	denyAll := controlplane.WorkloadIdentityPolicy{ID: "wli-1", Name: "closed", Permissions: json.RawMessage(`{"rules":[]}`)}
	unrestricted := controlplane.WorkloadIdentityPolicy{ID: "wli-1", Name: "open"}
	for _, tc := range []struct {
		name          string
		policies      []controlplane.WorkloadIdentityPolicy
		args          []string
		errorTerminal bool
		wantHint      bool
	}{
		{name: "table interactive restricted", policies: []controlplane.WorkloadIdentityPolicy{restricted}, args: []string{"list"}, errorTerminal: true, wantHint: true},
		{name: "table interactive deny all", policies: []controlplane.WorkloadIdentityPolicy{denyAll}, args: []string{"list"}, errorTerminal: true, wantHint: true},
		{name: "table interactive invalid", policies: []controlplane.WorkloadIdentityPolicy{invalid}, args: []string{"list"}, errorTerminal: true, wantHint: true},
		{name: "table interactive unrestricted", policies: []controlplane.WorkloadIdentityPolicy{unrestricted}, args: []string{"list"}, errorTerminal: true},
		{name: "table interactive empty", args: []string{"list"}, errorTerminal: true},
		{name: "table non-interactive restricted", policies: []controlplane.WorkloadIdentityPolicy{restricted}, args: []string{"list"}},
		{name: "json interactive restricted", policies: []controlplane.WorkloadIdentityPolicy{restricted}, args: []string{"list", "--format", "json"}, errorTerminal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.WorkloadIdentityPolicies = tc.policies
			saveStoredLogin(t, store, fake.URL, "ws-1")

			out, diagnostics, err := runCommandWith(t, Dependencies{
				IsErrorTerminal: func() bool { return tc.errorTerminal },
			}, append([]string{"--control-url", fake.URL, "oidc", "trust-policy"}, tc.args...)...)
			require.NoError(t, err)
			require.NotContains(t, out, hint)
			if tc.wantHint {
				require.Equal(t, hint+"\n", diagnostics)
			} else {
				require.Empty(t, diagnostics)
			}
		})
	}
}

func TestOIDCTrustPolicyGetResolvesIDOrUniqueName(t *testing.T) {
	for _, tc := range []struct {
		name        string
		input       string
		wantID      string
		wantName    string
		wantCode    int
		wantMessage string
	}{
		{name: "id takes precedence over a matching name", input: "wli-4", wantID: "wli-4", wantName: "duplicate"},
		{name: "unique name", input: "ci", wantID: "wli-2", wantName: "ci"},
		{name: "ambiguous name", input: "duplicate", wantCode: clierror.ExitUsage, wantMessage: "ambiguous"},
		{name: "missing", input: "missing", wantCode: clierror.ExitNotFound, wantMessage: "scope oidc trust-policy list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Alpha")}
			fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{
				{ID: "wli-2", Name: "ci", Issuer: "https://issuer.example.com", Subject: "repo:acme/ci"},
				{ID: "wli-3", Name: "duplicate", Issuer: "https://issuer.example.com", Subject: "repo:acme/one"},
				{ID: "wli-4", Name: "duplicate", Issuer: "https://issuer.example.com", Subject: "repo:acme/two"},
				{ID: "wli-5", Name: "wli-4", Issuer: "https://issuer.example.com", Subject: "repo:acme/three"},
			}
			saveStoredLogin(t, store, fake.URL, "ws-1")

			out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", tc.input, "--format", "json")
			if tc.wantCode != 0 {
				require.Equal(t, tc.wantCode, clierror.ExitCode(err))
				require.Contains(t, clierror.Render(err), tc.wantMessage)
				require.Empty(t, out)
				require.Empty(t, diagnostics)
				return
			}
			require.NoError(t, err)
			require.Empty(t, diagnostics)
			var policy map[string]any
			require.NoError(t, json.Unmarshal([]byte(out), &policy))
			require.Equal(t, tc.wantID, policy["id"])
			require.Equal(t, tc.wantName, policy["name"])
		})
	}
}

func TestOIDCTrustPolicyGetTableOutput(t *testing.T) {
	permissions := `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"table","database":"scopedb","schema":"public","name":"events"}]},{"effect":"deny","actions":["data:delete"],"resources":[{"type":"catalog"}]}]}`
	createdAt := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	updatedAt := time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC)
	lastExchangedAt := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)

	t.Run("restricted", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{
			ID: "wli-1", WorkspaceID: "ws-1", Name: "reader", Issuer: "https://issuer.example.com",
			Audience: "scopedb", Subject: "repo:acme/app", RequiredClaims: map[string]string{"environment": "production", "ref": "refs/heads/main"},
			Permissions: json.RawMessage(permissions), CreatedBy: "owner@example.com",
			CreatedAt: createdAt, UpdatedAt: updatedAt, LastExchangedAt: &lastExchangedAt,
		}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", "reader")
		require.NoError(t, err)
		require.Empty(t, diagnostics)
		for _, value := range []string{
			"FIELD", "VALUE", "Name", "reader", "ID", "wli-1", "Issuer", "https://issuer.example.com",
			"Audience", "scopedb", "Subject", "repo:acme/app", "Required claims", "environment=production,ref=refs/heads/main",
			"Created by", "owner@example.com", "Created", createdAt.Format(time.RFC3339),
			"Updated", updatedAt.Format(time.RFC3339), "Last exchanged", lastExchangedAt.Format(time.RFC3339),
		} {
			require.Contains(t, out, value)
		}
		require.JSONEq(t, permissions, permissionsBlock(t, out))
	})

	t.Run("unrestricted", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{
			ID: "wli-1", Name: "open", Issuer: "https://issuer.example.com", Audience: "scopedb",
			Subject: "repo:acme/app", CreatedAt: createdAt, UpdatedAt: createdAt,
		}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", "wli-1")
		require.NoError(t, err)
		require.Empty(t, diagnostics)
		require.Contains(t, out, "Required claims")
		require.Contains(t, out, "Permissions:\n    unrestricted\n")
		require.Regexp(t, `Last exchanged[^\n]*-`, out)
	})

	t.Run("invalid legacy array", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{
			ID: "wli-1", Name: "legacy", Issuer: "https://issuer.example.com", Audience: "scopedb",
			Subject: "repo:acme/app", CreatedAt: createdAt, UpdatedAt: createdAt,
			Permissions: json.RawMessage(`[{"resource":"table"}]`),
		}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", "wli-1")
		require.NoError(t, err)
		require.Empty(t, diagnostics)
		require.JSONEq(t, `[{"resource":"table"}]`, permissionsBlock(t, out))
	})
}

func TestOIDCTrustPolicyGetJSONOutput(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	permissions := `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"catalog"}]}]}`
	createdAt := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	updatedAt := time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC)
	fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{
		{
			ID: "wli-1", WorkspaceID: "ws-1", Name: "restricted", Issuer: "https://issuer.example.com",
			Audience: "scopedb", Subject: "repo:acme/app", RequiredClaims: map[string]string{"environment": "production"},
			Permissions: json.RawMessage(permissions), CreatedBy: "owner@example.com",
			CreatedAt: createdAt, UpdatedAt: updatedAt,
		},
		{
			ID: "wli-2", WorkspaceID: "ws-1", Name: "open", Issuer: "https://issuer.example.com",
			Audience: "scopedb", Subject: "repo:acme/open", CreatedBy: "owner@example.com",
			CreatedAt: createdAt, UpdatedAt: updatedAt,
		},
	}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "list", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var listed []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &listed))
	require.Len(t, listed, 2)
	require.Contains(t, listed[0], "workspace_id")
	require.Contains(t, listed[0], "required_claims")
	require.Contains(t, listed[0], "last_exchanged_at")
	require.Nil(t, listed[0]["last_exchanged_at"])
	require.NotContains(t, listed[1], "permissions")

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", "wli-1", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var restricted map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &restricted))
	require.Equal(t, listed[0], restricted)
	require.Equal(t, "ws-1", restricted["workspace_id"])
	require.Equal(t, "2026-12-01T02:03:04Z", restricted["created_at"])
	require.Equal(t, map[string]any{"environment": "production"}, restricted["required_claims"])

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", "wli-2", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var open map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &open))
	require.Equal(t, listed[1], open)
	require.NotContains(t, open, "permissions")
}

func TestOIDCProviderList(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	fake.WorkloadIdentityProviders = []controlplane.WorkloadIdentityProvider{
		{Name: "GitHub", Issuer: "https://token.actions.githubusercontent.com", Audience: "scopedb", Audiences: []string{"scopedb"}, Custom: false},
		{Name: "Raft", Issuer: "https://api.raft.build/oidc/team", Audience: "scopedb", Audiences: []string{"scopedb", "other"}, Custom: true},
	}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "provider", "list")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	for _, value := range []string{"NAME", "ISSUER", "AUDIENCES", "TYPE", "GitHub", "built-in", "Raft", "scopedb,other", "custom"} {
		require.Contains(t, out, value)
	}
	require.Regexp(t, `GitHub[^\n]*built-in`, out)
	require.Regexp(t, `Raft[^\n]*custom`, out)

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "provider", "list", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var providers []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &providers))
	require.Len(t, providers, 2)
	require.Equal(t, "GitHub", providers[0]["name"])
	require.Equal(t, "scopedb", providers[0]["audience"])
	require.Equal(t, []any{"scopedb"}, providers[0]["audiences"])
	require.Equal(t, false, providers[0]["custom"])
	require.Equal(t, true, providers[1]["custom"])
	require.Equal(t, []any{"scopedb", "other"}, providers[1]["audiences"])
}

func TestOIDCCommandHelpAndErrors(t *testing.T) {
	out, _, err := runCommand(t, "oidc", "--help")
	require.NoError(t, err)
	require.Contains(t, out, "trust-policy")
	require.Contains(t, out, "provider")
	require.Contains(t, out, "workspace owner")

	out, _, err = runCommand(t, "oidc", "trust-policy", "--help")
	require.NoError(t, err)
	require.Contains(t, out, "workload identities")
	require.Contains(t, out, "workspace owner")
	require.Contains(t, out, "list")
	require.Contains(t, out, "get")

	out, _, err = runCommand(t, "oidc", "provider", "--help")
	require.NoError(t, err)
	require.Contains(t, out, "workspace owner")
	require.Contains(t, out, "list")

	_, _, err = runCommand(t, "workload-identity")
	require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
	require.Contains(t, clierror.Render(err), "unknown command")

	_, _, err = runCommand(t, "oidc", "trust-policy", "get")
	require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
	require.Contains(t, clierror.Render(err), "expected 1 argument(s), received 0")

	_, _, err = runCommand(t, "oidc", "trust-policy", "get", " ")
	require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
	require.Contains(t, clierror.Render(err), "OIDC trust policy ID or name must not be empty")

	_, _, err = runCommand(t, "oidc", "trust-policy", "list", "--format", "yaml")
	require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
	require.Contains(t, clierror.Render(err), `unsupported format "yaml"; use table or json`)
}

func TestOIDCTrustPolicyListEmptyTable(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "list")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	require.Contains(t, out, "NAME")
	require.NotContains(t, out, "Run 'scope oidc trust-policy get")

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "list", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	require.JSONEq(t, `[]`, out)
}
