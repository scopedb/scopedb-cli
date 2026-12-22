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
	"strings"
	"testing"

	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/stretchr/testify/require"
)

func TestOIDCTrustPolicyDeleteConfirmation(t *testing.T) {
	const prompt = "Delete OIDC trust policy reader (wli/1 2)? [y/N] "
	t.Run("accept", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli/1 2", Name: "reader"}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("y\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "trust-policy", "delete", "wli/1 2")
		require.NoError(t, err)
		require.Equal(t, "Deleted OIDC trust policy reader (wli/1 2).\n", out)
		require.Contains(t, diagnostics, prompt)
		require.Equal(t, []string{"/api/workspaces/ws-1/workload-identities/wli%2F1%202"}, fake.WorkloadIdentityDeletePaths)
		require.Equal(t, []string{"wli/1 2"}, fake.DeletedWorkloadIdentities)
	})

	t.Run("decline", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader"}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "trust-policy", "delete", "wli-1")
		require.NoError(t, err)
		require.Equal(t, "Cancelled.\n", out)
		require.Contains(t, diagnostics, "Delete OIDC trust policy reader (wli-1)? [y/N] ")
		require.Empty(t, fake.WorkloadIdentityDeletePaths)
		require.Empty(t, fake.DeletedWorkloadIdentities)
	})
}

func TestOIDCTrustPolicyDeleteJSONOutput(t *testing.T) {
	t.Run("yes non-interactive", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader"}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "delete", "wli-1", "--yes", "--format", "json")
		require.NoError(t, err)
		require.Empty(t, diagnostics)
		require.JSONEq(t, `{"id":"wli-1","name":"reader","deleted":true}`, out)
		require.Equal(t, []string{"wli-1"}, fake.DeletedWorkloadIdentities)
	})

	t.Run("declined", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader"}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "trust-policy", "delete", "wli-1", "--format", "json")
		require.NoError(t, err)
		require.JSONEq(t, `{"id":"wli-1","name":"reader","deleted":false}`, out)
		require.Contains(t, diagnostics, "Delete OIDC trust policy reader (wli-1)? [y/N] ")
		require.Empty(t, fake.WorkloadIdentityDeletePaths)
	})
}

func TestOIDCTrustPolicyDeleteErrors(t *testing.T) {
	t.Run("not found locally", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		_, _, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "delete", "missing", "--yes")
		require.Equal(t, clierror.ExitNotFound, clierror.ExitCode(err))
		rendered := clierror.Render(err)
		require.Contains(t, rendered, `OIDC trust policy ID "missing" was not found`)
		require.Contains(t, rendered, "scope oidc trust-policy list")
		require.Empty(t, fake.WorkloadIdentityDeletePaths)
	})
}

func TestOIDCProviderDeleteConfirmation(t *testing.T) {
	const issuer = "https://issuer.example.com"
	providers := []controlplane.WorkloadIdentityProvider{
		{Name: "Raft", Issuer: issuer, Audiences: []string{"scopedb"}, Custom: true},
	}
	t.Run("accept warns about trust policies", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityProviders = append([]controlplane.WorkloadIdentityProvider(nil), providers...)
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{
			{ID: "wli-2", Name: "writer", Issuer: issuer},
			{ID: "wli-1", Name: "reader", Issuer: issuer},
			{ID: "wli-3", Name: "other", Issuer: "https://other.example.com"},
		}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("y\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "provider", "delete", issuer)
		require.NoError(t, err)
		require.Equal(t, "Deleted OIDC provider Raft (https://issuer.example.com).\n", out)
		require.Contains(t, diagnostics, "Warning: deleting OIDC provider Raft (https://issuer.example.com) also deletes 2 trust policies using its issuer, along with their exchanged credentials:\n  - reader (wli-1)\n  - writer (wli-2)\n")
		require.NotContains(t, diagnostics, "other")
		require.Contains(t, diagnostics, "Delete OIDC provider Raft (https://issuer.example.com)? [y/N] ")
		require.Len(t, fake.WorkloadIdentityProviderDeleteBodies, 1)
		wire := bodyWire(t, fake.WorkloadIdentityProviderDeleteBodies[0])
		require.ElementsMatch(t, []string{"issuer"}, mapKeys(wire))
		require.JSONEq(t, `"https://issuer.example.com"`, string(wire["issuer"]))
	})

	t.Run("decline", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityProviders = append([]controlplane.WorkloadIdentityProvider(nil), providers...)
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader", Issuer: issuer}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "provider", "delete", issuer)
		require.NoError(t, err)
		require.Equal(t, "Cancelled.\n", out)
		require.Contains(t, diagnostics, "Warning: deleting OIDC provider Raft (https://issuer.example.com) also deletes 1 trust policy using its issuer, along with their exchanged credentials:\n  - reader (wli-1)\n")
		require.Contains(t, diagnostics, "Delete OIDC provider Raft (https://issuer.example.com)? [y/N] ")
		require.Empty(t, fake.WorkloadIdentityProviderDeleteBodies)
	})

	t.Run("decline with no trust policies", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityProviders = append([]controlplane.WorkloadIdentityProvider(nil), providers...)
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "provider", "delete", issuer)
		require.NoError(t, err)
		require.Equal(t, "Cancelled.\n", out)
		require.Contains(t, diagnostics, "Warning: deleting OIDC provider Raft (https://issuer.example.com) also deletes any trust policies that use its issuer, along with their exchanged credentials.\n")
		require.Contains(t, diagnostics, "Delete OIDC provider Raft (https://issuer.example.com)? [y/N] ")
		require.Empty(t, fake.WorkloadIdentityProviderDeleteBodies)
	})
}

func TestOIDCProviderDeleteJSONOutput(t *testing.T) {
	const issuer = "https://issuer.example.com"
	t.Run("yes non-interactive", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityProviders = []controlplane.WorkloadIdentityProvider{{Name: "Raft", Issuer: issuer, Custom: true}}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader", Issuer: issuer}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "provider", "delete", "  "+issuer+"  ", "--yes", "--format", "json")
		require.NoError(t, err)
		require.Equal(t, "Warning: deleting OIDC provider Raft (https://issuer.example.com) also deletes 1 trust policy using its issuer, along with their exchanged credentials:\n  - reader (wli-1)\n", diagnostics)
		require.JSONEq(t, `{"issuer":"https://issuer.example.com","name":"Raft","deleted":true}`, out)
		require.Len(t, fake.WorkloadIdentityProviderDeleteBodies, 1)
		wire := bodyWire(t, fake.WorkloadIdentityProviderDeleteBodies[0])
		require.ElementsMatch(t, []string{"issuer"}, mapKeys(wire))
		require.JSONEq(t, `"https://issuer.example.com"`, string(wire["issuer"]))
	})

	t.Run("declined", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityProviders = []controlplane.WorkloadIdentityProvider{{Name: "Raft", Issuer: issuer, Custom: true}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "provider", "delete", issuer, "--format", "json")
		require.NoError(t, err)
		require.JSONEq(t, `{"issuer":"https://issuer.example.com","name":"Raft","deleted":false}`, out)
		require.Contains(t, diagnostics, "Delete OIDC provider Raft (https://issuer.example.com)? [y/N] ")
		require.Empty(t, fake.WorkloadIdentityProviderDeleteBodies)
	})
}

func TestOIDCProviderDeleteErrors(t *testing.T) {
	t.Run("not found locally", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		_, _, err := runCommand(t, "--control-url", fake.URL, "oidc", "provider", "delete", "https://missing.example.com", "--yes")
		require.Equal(t, clierror.ExitNotFound, clierror.ExitCode(err))
		rendered := clierror.Render(err)
		require.Contains(t, rendered, `OIDC provider issuer "https://missing.example.com" was not found`)
		require.Contains(t, rendered, "scope oidc provider list")
		require.Empty(t, fake.WorkloadIdentityProviderDeleteBodies)
	})

	t.Run("built-in provider", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityProviders = []controlplane.WorkloadIdentityProvider{{Name: "GitHub Actions", Issuer: "https://token.actions.githubusercontent.com"}}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		_, _, err := runCommand(t, "--control-url", fake.URL, "oidc", "provider", "delete", "https://token.actions.githubusercontent.com", "--yes")
		require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
		rendered := clierror.Render(err)
		require.Contains(t, rendered, "is built in and cannot be deleted")
		require.Contains(t, rendered, "scope oidc provider list")
		require.Empty(t, fake.WorkloadIdentityProviderDeleteBodies)
	})
}

func TestOIDCDeleteValidation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		wantMessage string
	}{
		{name: "empty trust policy id", args: []string{"oidc", "trust-policy", "delete", " "}, wantMessage: "OIDC trust policy ID must not be empty"},
		{name: "empty provider issuer", args: []string{"oidc", "provider", "delete", " "}, wantMessage: "OIDC provider issuer must not be empty"},
		{name: "trust policy requires yes", args: []string{"oidc", "trust-policy", "delete", "wli-1"}, wantMessage: "--yes is required when input is not interactive"},
		{name: "provider requires yes", args: []string{"oidc", "provider", "delete", "https://issuer.example.com"}, wantMessage: "--yes is required when input is not interactive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, _ := setupCLITest(t)
			_, _, err := runCommand(t, append([]string{"--control-url", fake.URL}, tc.args...)...)
			require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
			require.Contains(t, clierror.Render(err), tc.wantMessage)
			require.Empty(t, fake.WorkloadIdentityDeletePaths)
			require.Empty(t, fake.WorkloadIdentityProviderDeleteBodies)
		})
	}
}
