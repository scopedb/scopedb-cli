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
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/stretchr/testify/require"
)

func TestOIDCTrustPolicyUpdate(t *testing.T) {
	const permissions = `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"catalog"}]}]}`
	createdAt := time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC)
	updatedAt := time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC)
	basePolicy := controlplane.WorkloadIdentityPolicy{
		ID: "wli-1", Name: "reader", Issuer: "https://issuer.example.com", Audience: "scopedb",
		Subject: "repo:acme/app", RequiredClaims: map[string]string{"environment": "production"},
		CreatedBy: "owner@example.com", CreatedAt: createdAt, UpdatedAt: updatedAt,
	}

	for _, tc := range []struct {
		name        string
		flags       []string
		policy      controlplane.WorkloadIdentityPolicy
		wantMethod  string
		wantBody    string
		wantOut     string
		wantDiag    string
		checkOutput func(t *testing.T, out string)
	}{
		{
			name:       "set permissions",
			flags:      []string{"--permissions", permissions, "--yes"},
			policy:     basePolicy,
			wantMethod: http.MethodPut,
			wantBody:   permissions,
			wantDiag:   "Updated OIDC trust policy reader (wli-1).\n",
			checkOutput: func(t *testing.T, out string) {
				require.JSONEq(t, permissions, permissionsBlock(t, out))
			},
		},
		{
			name:       "reset permissions to unrestricted",
			flags:      []string{"--unrestricted", "--yes"},
			wantMethod: http.MethodDelete,
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				policy.Permissions = json.RawMessage(permissions)
				return policy
			}(),
			wantDiag: "Updated OIDC trust policy reader (wli-1).\n",
			checkOutput: func(t *testing.T, out string) {
				require.Contains(t, out, "Permissions:\n    unrestricted\n")
			},
		},
		{
			name:       "json output removes permissions",
			flags:      []string{"--unrestricted", "--format", "json", "--yes"},
			wantMethod: http.MethodDelete,
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				policy.Permissions = json.RawMessage(permissions)
				return policy
			}(),
			wantOut: `{"id":"wli-1","name":"reader","issuer":"https://issuer.example.com","audience":"scopedb","subject":"repo:acme/app","required_claims":{"environment":"production"},"created_by":"owner@example.com","created_at":"2026-12-01T02:03:04Z","updated_at":"2026-12-02T03:04:05Z","last_exchanged_at":null}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{tc.policy}
			saveStoredLogin(t, store, fake.URL, "ws-1")

			args := append([]string{"--control-url", fake.URL, "oidc", "trust-policy", "update", "wli-1"}, tc.flags...)
			out, diagnostics, err := runCommand(t, args...)
			require.NoError(t, err)
			require.Equal(t, tc.wantDiag, diagnostics)
			if tc.wantOut != "" {
				var got, want map[string]any
				require.NoError(t, json.Unmarshal([]byte(out), &got))
				require.NoError(t, json.Unmarshal([]byte(tc.wantOut), &want))
				require.Equal(t, want, got)
				require.NotContains(t, got, "permissions")
			}
			if tc.checkOutput != nil {
				tc.checkOutput(t, out)
			}
			require.Equal(t, []string{tc.wantMethod}, fake.WorkloadIdentityPermissionMethods)
			require.Equal(t, []string{"/api/workspaces/ws-1/workload-identities/wli-1/permissions"}, fake.WorkloadIdentityPermissionPaths)
			require.Len(t, fake.WorkloadIdentityPermissionBodies, 1)
			require.Equal(t, tc.wantBody, string(fake.WorkloadIdentityPermissionBodies[0]))
		})
	}
}

func TestOIDCTrustPolicyUpdateConfirmation(t *testing.T) {
	const permissions = `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"catalog"}]}]}`
	assertBeforePrompt := func(t *testing.T, diagnostics, want, prompt string) {
		t.Helper()
		wantIndex := strings.Index(diagnostics, want)
		require.NotEqual(t, -1, wantIndex, diagnostics)
		promptIndex := strings.Index(diagnostics, prompt)
		require.NotEqual(t, -1, promptIndex, diagnostics)
		require.Less(t, wantIndex, promptIndex, diagnostics)
	}

	t.Run("accept", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader", Permissions: json.RawMessage(permissions)}}
		saveStoredLogin(t, store, fake.URL, "ws-1")
		const prompt = "Update OIDC trust policy reader (wli-1) with --unrestricted, resetting permissions to unrestricted access? [y/N] "

		_, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("y\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "trust-policy", "update", "wli-1", "--unrestricted")
		require.NoError(t, err)
		assertBeforePrompt(t, diagnostics, "Permissions:\n", prompt)
		assertBeforePrompt(t, diagnostics, `"data:read"`, prompt)
		require.Contains(t, diagnostics, prompt)
		require.Contains(t, diagnostics, "Updated OIDC trust policy reader (wli-1).\n")
		require.Equal(t, []string{http.MethodDelete}, fake.WorkloadIdentityPermissionMethods)
	})

	t.Run("decline restricted permissions", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader", Permissions: json.RawMessage(permissions)}}
		saveStoredLogin(t, store, fake.URL, "ws-1")
		const prompt = "Update OIDC trust policy reader (wli-1) with --permissions, replacing the existing rules? [y/N] "

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "trust-policy", "update", "wli-1", "--permissions", `{"rules":[]}`)
		require.NoError(t, err)
		require.Equal(t, "Cancelled.\n", out)
		assertBeforePrompt(t, diagnostics, "Permissions:\n", prompt)
		assertBeforePrompt(t, diagnostics, `"data:read"`, prompt)
		require.Contains(t, diagnostics, prompt)
		require.Empty(t, fake.WorkloadIdentityPermissionMethods)
		require.Empty(t, fake.WorkloadIdentityPermissionPaths)
		require.Empty(t, fake.WorkloadIdentityPermissionBodies)
	})

	t.Run("decline unrestricted permissions", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader"}}
		saveStoredLogin(t, store, fake.URL, "ws-1")
		const prompt = "Update OIDC trust policy reader (wli-1) with --unrestricted, resetting permissions to unrestricted access? [y/N] "

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "trust-policy", "update", "wli-1", "--unrestricted")
		require.NoError(t, err)
		require.Equal(t, "Cancelled.\n", out)
		assertBeforePrompt(t, diagnostics, "Permissions:\n    unrestricted\n", prompt)
		require.Contains(t, diagnostics, prompt)
		require.Empty(t, fake.WorkloadIdentityPermissionMethods)
	})

	t.Run("decline json", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader"}}
		saveStoredLogin(t, store, fake.URL, "ws-1")
		const prompt = "Update OIDC trust policy reader (wli-1) with --unrestricted, resetting permissions to unrestricted access? [y/N] "

		out, diagnostics, err := runCommandWith(t, Dependencies{
			In:              strings.NewReader("n\n"),
			IsInputTerminal: func() bool { return true },
		}, "--control-url", fake.URL, "oidc", "trust-policy", "update", "wli-1", "--unrestricted", "--format", "json")
		require.NoError(t, err)
		require.JSONEq(t, `{"id":"wli-1","name":"reader","updated":false}`, out)
		assertBeforePrompt(t, diagnostics, "Permissions:\n    unrestricted\n", prompt)
		require.Contains(t, diagnostics, prompt)
		require.Empty(t, fake.WorkloadIdentityPermissionMethods)
	})
}

func TestOIDCTrustPolicyUpdateValidation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		wantMessage string
	}{
		{name: "empty id", args: []string{"oidc", "trust-policy", "update", " ", "--unrestricted"}, wantMessage: "OIDC trust policy ID must not be empty"},
		{name: "no changes", args: []string{"oidc", "trust-policy", "update", "wli-1"}, wantMessage: "specify --permissions or --unrestricted"},
		{name: "permissions conflict", args: []string{"oidc", "trust-policy", "update", "wli-1", "--permissions", `{"rules":[]}`, "--unrestricted"}, wantMessage: "--permissions and --unrestricted cannot be used together"},
		{name: "invalid permissions", args: []string{"oidc", "trust-policy", "update", "wli-1", "--permissions", "not-json"}, wantMessage: `--permissions must be a JSON object with a "rules" array`},
		{name: "requires yes", args: []string{"oidc", "trust-policy", "update", "wli-1", "--unrestricted"}, wantMessage: "--yes is required when input is not interactive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, _ := setupCLITest(t)
			_, _, err := runCommand(t, append([]string{"--control-url", fake.URL}, tc.args...)...)
			require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
			require.Contains(t, clierror.Render(err), tc.wantMessage)
			require.Empty(t, fake.WorkloadIdentityPermissionMethods)
		})
	}
}

func TestOIDCTrustPolicyUpdateErrors(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	_, _, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "update", "missing", "--unrestricted", "--yes")
	require.Equal(t, clierror.ExitNotFound, clierror.ExitCode(err))
	rendered := clierror.Render(err)
	require.Contains(t, rendered, `OIDC trust policy ID "missing" was not found`)
	require.Contains(t, rendered, "scope oidc trust-policy list")
	require.Empty(t, fake.WorkloadIdentityPermissionMethods)
}
