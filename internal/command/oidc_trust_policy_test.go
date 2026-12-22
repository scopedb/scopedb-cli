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
	legacy := `[{"resource":"table"}]`
	lastExchanged := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC)
	fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{
		{ID: "wli-open", Name: "open", Issuer: "https://issuer.example.com", Subject: "repo:acme/open"},
		{ID: "wli-one", Name: "one", Issuer: "https://issuer.example.com", Subject: "repo:acme/one", Permissions: json.RawMessage(oneRule), LastExchangedAt: &lastExchanged},
		{ID: "wli-legacy", Name: "legacy", Issuer: "https://issuer.example.com", Subject: "repo:acme/legacy", Permissions: json.RawMessage(legacy)},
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
		{"one", "1 rule"},
		{"legacy", "invalid"},
	} {
		require.Regexp(t, regexp.QuoteMeta(tc.name)+`[^\n]*`+regexp.QuoteMeta(tc.summary), out)
	}
	require.Regexp(t, `one[^\n]*`+regexp.QuoteMeta(lastExchanged.Format(time.RFC3339)), out)

	out, diagnostics, err = runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "list", "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var items []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &items))
	require.Len(t, items, 3)
	require.NotContains(t, items[0], "permissions")
	require.NotContains(t, items[0], "required_claims")
	require.Equal(t, "2026-12-03T04:05:06Z", items[1]["last_exchanged_at"])
	require.NotNil(t, items[1]["permissions"])
	require.Equal(t, []any{map[string]any{"resource": "table"}}, items[2]["permissions"])
}

func TestOIDCTrustPolicyListPermissionsHint(t *testing.T) {
	const hint = "Run 'scope oidc trust-policy get <id>' to inspect full permissions, or use '--format json'."
	restricted := controlplane.WorkloadIdentityPolicy{ID: "wli-1", Name: "restricted", Permissions: json.RawMessage(`{"rules":[{"effect":"allow"}]}`)}
	unrestricted := controlplane.WorkloadIdentityPolicy{ID: "wli-1", Name: "open"}
	for _, tc := range []struct {
		name          string
		policies      []controlplane.WorkloadIdentityPolicy
		errorTerminal bool
		wantHint      bool
	}{
		{name: "interactive restricted", policies: []controlplane.WorkloadIdentityPolicy{restricted}, errorTerminal: true, wantHint: true},
		{name: "interactive unrestricted", policies: []controlplane.WorkloadIdentityPolicy{unrestricted}, errorTerminal: true},
		{name: "non-interactive restricted", policies: []controlplane.WorkloadIdentityPolicy{restricted}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.WorkloadIdentityPolicies = tc.policies
			saveStoredLogin(t, store, fake.URL, "ws-1")

			out, diagnostics, err := runCommandWith(t, Dependencies{
				IsErrorTerminal: func() bool { return tc.errorTerminal },
			}, "--control-url", fake.URL, "oidc", "trust-policy", "list")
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

func TestOIDCTrustPolicyGetReportsNotFound(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Alpha")}
	fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "ci"}}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", "ci", "--format", "json")
	require.Equal(t, clierror.ExitNotFound, clierror.ExitCode(err))
	require.Contains(t, clierror.Render(err), `OIDC trust policy ID "ci" was not found`)
	require.Contains(t, clierror.Render(err), "scope oidc trust-policy list")
	require.Empty(t, out)
	require.Empty(t, diagnostics)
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

		out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "get", "wli-1")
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
