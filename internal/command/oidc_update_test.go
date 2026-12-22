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
		wantBody    string
		wantOut     string
		wantDiag    string
		checkOutput func(t *testing.T, out string)
	}{
		{
			name:  "set permissions",
			flags: []string{"--permissions", permissions},
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				return policy
			}(),
			wantBody: `{"permissions":` + permissions + `}`,
			wantDiag: "Updated OIDC trust policy reader (wli-1).\n",
			checkOutput: func(t *testing.T, out string) {
				require.JSONEq(t, permissions, permissionsBlock(t, out))
				require.Contains(t, out, "Required claims")
				require.Regexp(t, `environment=production`, out)
			},
		},
		{
			name:  "reset permissions to unrestricted",
			flags: []string{"--unrestricted"},
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				policy.Permissions = json.RawMessage(permissions)
				return policy
			}(),
			wantBody: `{"permissions":null}`,
			wantDiag: "Updated OIDC trust policy reader (wli-1).\n",
			checkOutput: func(t *testing.T, out string) {
				require.Contains(t, out, "Permissions:\n    unrestricted\n")
			},
		},
		{
			name:  "change required claims",
			flags: []string{"--required-claim", "environment=staging", "--required-claim", "ref=refs/heads/main"},
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				policy.Permissions = json.RawMessage(permissions)
				return policy
			}(),
			wantBody: `{"required_claims":{"environment":"staging","ref":"refs/heads/main"}}`,
			wantDiag: "Updated OIDC trust policy reader (wli-1).\n",
			checkOutput: func(t *testing.T, out string) {
				require.Regexp(t, `environment=staging,ref=refs/heads/main`, out)
				require.JSONEq(t, permissions, permissionsBlock(t, out))
			},
		},
		{
			name:  "clear required claims",
			flags: []string{"--clear-required-claims"},
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				policy.Permissions = json.RawMessage(permissions)
				return policy
			}(),
			wantBody: `{"required_claims":null}`,
			wantDiag: "Updated OIDC trust policy reader (wli-1).\n",
			checkOutput: func(t *testing.T, out string) {
				require.Regexp(t, `Required claims[^\n]*-`, out)
				require.JSONEq(t, permissions, permissionsBlock(t, out))
			},
		},
		{
			name:  "update permissions and required claims",
			flags: []string{"--permissions", permissions, "--required-claim", "environment=production", "--required-claim", "ref=refs/heads/main"},
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				return policy
			}(),
			wantBody: `{"required_claims":{"environment":"production","ref":"refs/heads/main"},"permissions":` + permissions + `}`,
			wantDiag: "Updated OIDC trust policy reader (wli-1).\n",
			checkOutput: func(t *testing.T, out string) {
				require.Regexp(t, `environment=production,ref=refs/heads/main`, out)
				require.JSONEq(t, permissions, permissionsBlock(t, out))
			},
		},
		{
			name:  "json output removes permissions and claims",
			flags: []string{"--unrestricted", "--clear-required-claims", "--format", "json"},
			policy: func() controlplane.WorkloadIdentityPolicy {
				policy := basePolicy
				policy.Permissions = json.RawMessage(permissions)
				return policy
			}(),
			wantBody: `{"required_claims":null,"permissions":null}`,
			wantOut:  `{"id":"wli-1","name":"reader","issuer":"https://issuer.example.com","audience":"scopedb","subject":"repo:acme/app","created_by":"owner@example.com","created_at":"2026-12-01T02:03:04Z","updated_at":"2026-12-02T03:04:05Z","last_exchanged_at":null}`,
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
				require.NotContains(t, got, "required_claims")
			}
			if tc.checkOutput != nil {
				tc.checkOutput(t, out)
			}
			require.Len(t, fake.WorkloadIdentityUpdateBodies, 1)
			require.Equal(t, []string{"/api/workspaces/ws-1/workload-identities/wli-1"}, fake.WorkloadIdentityUpdatePaths)
			require.Equal(t, tc.wantBody, string(fake.WorkloadIdentityUpdateBodies[0]))
		})
	}
}

func TestOIDCTrustPolicyUpdateJSONPreservesUnchangedFields(t *testing.T) {
	const permissions = `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"catalog"}]}]}`
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{
		ID: "wli-1", Name: "reader", Issuer: "https://issuer.example.com", Audience: "scopedb",
		Subject: "repo:acme/app", RequiredClaims: map[string]string{"environment": "production"},
		Permissions: json.RawMessage(permissions), CreatedBy: "owner@example.com",
	}}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "update", "wli-1", "--permissions", permissions, "--format", "json")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	var got map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &got))
	require.Equal(t, map[string]any{"environment": "production"}, got["required_claims"])
	require.NotNil(t, got["permissions"])
	require.Len(t, fake.WorkloadIdentityUpdateBodies, 1)
	wire := bodyWire(t, fake.WorkloadIdentityUpdateBodies[0])
	require.ElementsMatch(t, []string{"permissions"}, mapKeys(wire))
	require.JSONEq(t, permissions, string(wire["permissions"]))
}

func TestOIDCTrustPolicyUpdateValidation(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		wantMessage string
	}{
		{name: "empty id", args: []string{"oidc", "trust-policy", "update", " ", "--unrestricted"}, wantMessage: "OIDC trust policy ID must not be empty"},
		{name: "no changes", args: []string{"oidc", "trust-policy", "update", "wli-1"}, wantMessage: "specify --permissions, --unrestricted, --required-claim, or --clear-required-claims"},
		{name: "permissions conflict", args: []string{"oidc", "trust-policy", "update", "wli-1", "--permissions", `{"rules":[]}`, "--unrestricted"}, wantMessage: "--permissions and --unrestricted cannot be used together"},
		{name: "required claims conflict", args: []string{"oidc", "trust-policy", "update", "wli-1", "--required-claim", "environment=production", "--clear-required-claims"}, wantMessage: "--required-claim and --clear-required-claims cannot be used together"},
		{name: "invalid permissions", args: []string{"oidc", "trust-policy", "update", "wli-1", "--permissions", "not-json"}, wantMessage: `--permissions must be a JSON object with a "rules" array`},
		{name: "claim missing equals", args: []string{"oidc", "trust-policy", "update", "wli-1", "--required-claim", "environment"}, wantMessage: "--required-claim must use key=value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader"}}
			saveStoredLogin(t, store, fake.URL, "ws-1")
			_, _, err := runCommand(t, append([]string{"--control-url", fake.URL}, tc.args...)...)
			require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
			require.Contains(t, clierror.Render(err), tc.wantMessage)
			require.Empty(t, fake.WorkloadIdentityUpdateBodies)
		})
	}
}

func TestOIDCTrustPolicyUpdateErrors(t *testing.T) {
	t.Run("not found locally", func(t *testing.T) {
		fake, store := setupCLITest(t)
		fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
		saveStoredLogin(t, store, fake.URL, "ws-1")

		_, _, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "update", "missing", "--unrestricted")
		require.Equal(t, clierror.ExitNotFound, clierror.ExitCode(err))
		rendered := clierror.Render(err)
		require.Contains(t, rendered, `OIDC trust policy ID "missing" was not found`)
		require.Contains(t, rendered, "scope oidc trust-policy list")
		require.Empty(t, fake.WorkloadIdentityUpdateBodies)
	})

	for _, tc := range []struct {
		name        string
		status      int
		message     string
		wantCode    int
		wantMessage string
		wantHint    string
	}{
		{name: "api 400 validation error", status: 400, message: `required_claims: unknown field "iss"`, wantCode: clierror.ExitGeneral, wantMessage: `required_claims: unknown field "iss"`},
		{name: "api 404 missing policy", status: 404, message: "workload identity not found", wantCode: clierror.ExitNotFound, wantMessage: "workload identity not found"},
		{name: "api 403 non-owner", status: 403, message: "forbidden", wantCode: clierror.ExitAuth, wantMessage: "forbidden", wantHint: "scope auth login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.WorkloadIdentityPolicies = []controlplane.WorkloadIdentityPolicy{{ID: "wli-1", Name: "reader"}}
			fake.WorkloadIdentityUpdateStatus = tc.status
			fake.WorkloadIdentityUpdateError = tc.message
			saveStoredLogin(t, store, fake.URL, "ws-1")

			_, _, err := runCommand(t, "--control-url", fake.URL, "oidc", "trust-policy", "update", "wli-1", "--unrestricted")
			require.Equal(t, tc.wantCode, clierror.ExitCode(err))
			rendered := clierror.Render(err)
			require.Contains(t, rendered, tc.wantMessage)
			if tc.wantHint != "" {
				require.Contains(t, rendered, tc.wantHint)
			}
			require.Len(t, fake.WorkloadIdentityUpdateBodies, 1)
			require.Equal(t, `{"permissions":null}`, string(fake.WorkloadIdentityUpdateBodies[0]))
		})
	}
}
