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
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/stretchr/testify/require"
)

type confirmationReader struct {
	*strings.Reader
	beforeRead func() error
}

func (r confirmationReader) Read(p []byte) (int, error) {
	if err := r.beforeRead(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func TestAPIKeyRevokeRefreshesAfterConfirmation(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	fake.APIKeys = []controlplane.APIKey{{ID: "key-1", Name: "automation", Status: "active"}}
	fake.RefreshedAccessToken = "oat_rotated"
	started := time.Now().UTC()
	now := started
	saveLogin(t, store, fake.URL, "ws-1", started.Add(2*time.Minute), started.Add(24*time.Hour))
	var deleteToken, deletePath string
	out, _, err := runCommandWith(t, Dependencies{
		In: confirmationReader{Reader: strings.NewReader("y\n"), beforeRead: func() error {
			now = started.Add(5 * time.Minute)
			// A concurrent workspace selection must not redirect the confirmed deletion.
			state, err := store.Load(fake.URL)
			if err != nil {
				return err
			}
			state.WorkspaceID = "ws-2"
			return store.Save(fake.URL, state)
		}},
		IsInputTerminal: func() bool { return true },
		Now:             func() time.Time { return now },
		HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodDelete {
				deleteToken, deletePath = r.Header.Get("Authorization"), r.URL.Path
			}
			return http.DefaultTransport.RoundTrip(r)
		})},
	}, "--control-url", fake.URL, "api-key", "revoke", "key-1", "--format", "json")
	require.NoError(t, err)
	require.Equal(t, 1, fake.Refreshes)
	require.Equal(t, "Bearer "+fake.RefreshedAccessToken, deleteToken)
	require.Equal(t, "/api/workspaces/ws-1/api-keys/key-1", deletePath)
	require.JSONEq(t, `{"id":"key-1","name":"automation","revoked":true}`, out)
}

func TestAPIKeyRevokeStopsOnHTTPFailure(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			fake.APIKeys = []controlplane.APIKey{{ID: "key-1", Name: "automation"}}
			saveStoredLogin(t, store, fake.URL, "ws-1")
			out, _, err := runCommandWith(t, Dependencies{
				HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.Method == method && strings.Contains(r.URL.Path, "/api-keys") {
						return nil, io.ErrUnexpectedEOF
					}
					return http.DefaultTransport.RoundTrip(r)
				})},
			}, "--control-url", fake.URL, "api-key", "revoke", "key-1", "--yes", "--format", "json")
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			require.Empty(t, out)
			require.Empty(t, fake.RevokedAPIKeys)
		})
	}
}

func TestAPIKeyListIdentifiesDuplicateNamesByCreator(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	fake.APIKeys = []controlplane.APIKey{
		{ID: "key-1", Name: "automation", CreatedBy: "alice@example.com", Key: "alice-key-secret"},
		{ID: "key-2", Name: "automation", CreatedBy: "bob@example.com", Key: "bob-key-secret"},
	}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "api-key", "list")
	require.NoError(t, err)
	require.Empty(t, diagnostics)
	for _, key := range fake.APIKeys {
		require.Regexp(t, regexp.QuoteMeta(key.ID)+`[^\n]*`+regexp.QuoteMeta(key.CreatedBy), out)
		require.NotContains(t, out+diagnostics, key.Key)
	}
}

func TestAPIKeyCreateSendsRequestedExpiration(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name    string
		flags   []string
		expires time.Time
	}{
		{name: "default", expires: now.Add(defaultAPIKeyLifetime)},
		{name: "relative", flags: []string{"--expires-in", "12h"}, expires: now.Add(12 * time.Hour)},
		{name: "absolute", flags: []string{"--expires-at", now.Add(48 * time.Hour).Format(time.RFC3339)}, expires: now.Add(48 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
			saveStoredLogin(t, store, fake.URL, "ws-1")

			args := append([]string{"--control-url", fake.URL, "api-key", "create", "automation"}, tc.flags...)
			out, diagnostics, err := runCommandWith(t, Dependencies{
				Now: func() time.Time { return now },
			}, args...)
			require.NoError(t, err)
			require.Equal(t, "secret-key\n", out)
			require.Contains(t, diagnostics, "expiring "+tc.expires.Format(time.RFC3339))
			require.Len(t, fake.APIKeyRequests, 1)
			require.Equal(t, tc.expires, fake.APIKeyRequests[0].ExpiresAt)
		})
	}
}

func TestAPIKeyCreateSendsPermissions(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	permissions := `{"rules":[{"effect":"allow","actions":["data:read","catalog:read"],"resources":[{"type":"table","database":"scopedb","schema":"public","name":"events"}]},{"effect":"deny","actions":["data:delete"],"resources":[{"type":"catalog"}]}]}`
	_, _, err := runCommand(t, "--control-url", fake.URL, "api-key", "create", "ingest", "--permissions", permissions)
	require.NoError(t, err)
	require.Len(t, fake.APIKeyRequestBodies, 1)
	var wire map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(fake.APIKeyRequestBodies[0], &wire))
	require.Equal(t, `"ingest"`, string(wire["name"]))
	require.JSONEq(t, permissions, string(wire["permissions"]))

	_, _, err = runCommand(t, "--control-url", fake.URL, "api-key", "create", "open")
	require.NoError(t, err)
	require.Len(t, fake.APIKeyRequestBodies, 2)
	require.NotContains(t, string(fake.APIKeyRequestBodies[1]), "permissions")

	denyAll := `{"rules":[]}`
	_, _, err = runCommand(t, "--control-url", fake.URL, "api-key", "create", "deny-all", "--permissions", denyAll)
	require.NoError(t, err)
	require.Len(t, fake.APIKeyRequestBodies, 3)
	var denyWire map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(fake.APIKeyRequestBodies[2], &denyWire))
	require.JSONEq(t, denyAll, string(denyWire["permissions"]))

	for _, tc := range []struct {
		name  string
		value string
	}{
		{name: "not json", value: "not-json"},
		{name: "legacy array", value: `[{"resource":"table"}]`},
		{name: "json null", value: `null`},
		{name: "missing rules", value: `{}`},
		{name: "null rules", value: `{"rules":null}`},
		{name: "non-array rules", value: `{"rules":{}}`},
		{name: "whitespace", value: " "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runCommand(t, "--control-url", fake.URL, "api-key", "create", "ingest", "--permissions", tc.value)
			require.Error(t, err)
			require.Equal(t, clierror.ExitUsage, clierror.ExitCode(err))
			require.Contains(t, clierror.Render(err), `--permissions must be a JSON object with a "rules" array`)
		})
	}
	require.Len(t, fake.APIKeyRequestBodies, 3)
}

func TestAPIKeyJSONOutputIncludesPermissions(t *testing.T) {
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Shared")}
	saveStoredLogin(t, store, fake.URL, "ws-1")

	permissions := `{"rules":[{"effect":"allow","actions":["data:read"],"resources":[{"type":"table","database":"scopedb","schema":"public","name":"events"}]}]}`
	out, _, err := runCommand(t, "--control-url", fake.URL, "api-key", "create", "restricted", "--permissions", permissions, "--format", "json")
	require.NoError(t, err)
	var created map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(out), &created))
	require.JSONEq(t, permissions, string(created["permissions"]))

	out, _, err = runCommand(t, "--control-url", fake.URL, "api-key", "create", "open", "--format", "json")
	require.NoError(t, err)
	require.NotContains(t, out, `"permissions"`)

	fake.APIKeys = []controlplane.APIKey{
		{ID: "key-1", Name: "restricted", Status: "active", Permissions: json.RawMessage(permissions)},
		{ID: "key-2", Name: "open", Status: "active"},
	}
	out, _, err = runCommand(t, "--control-url", fake.URL, "api-key", "list", "--format", "json")
	require.NoError(t, err)
	var listed []map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(out), &listed))
	require.Len(t, listed, 2)
	require.JSONEq(t, permissions, string(listed[0]["permissions"]))
	require.NotContains(t, listed[1], "permissions")
}

func TestAPIKeyRevokeResolvesIDOrUniqueName(t *testing.T) {
	fullKey := "sk_" + strings.Repeat("a", 16) + strings.Repeat("b", 48)
	for _, tc := range []struct {
		name        string
		input       string
		wantID      string
		wantName    string
		wantCode    int
		wantMessage string
	}{
		{name: "id takes precedence over a matching name", input: "key-4", wantID: "key-4", wantName: "duplicate"},
		{name: "unique name", input: "ci", wantID: "key-2", wantName: "ci"},
		{name: "ambiguous name", input: "duplicate", wantCode: clierror.ExitUsage, wantMessage: "ambiguous"},
		{name: "full secret is not an ID", input: fullKey, wantCode: clierror.ExitNotFound, wantMessage: "scope api-key list"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake, store := setupCLITest(t)
			fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Alpha")}
			fake.APIKeys = []controlplane.APIKey{
				{ID: "key-2", Name: "ci", Status: "active"},
				{ID: "key-3", Name: "duplicate", Status: "active"},
				{ID: "key-4", Name: "duplicate", Status: "active"},
				{ID: "key-5", Name: "key-4", Status: "active"},
			}
			saveStoredLogin(t, store, fake.URL, "ws-1")

			out, diagnostics, err := runCommand(t, "--control-url", fake.URL, "api-key", "revoke", tc.input, "--yes")
			if tc.wantCode != 0 {
				require.Equal(t, tc.wantCode, clierror.ExitCode(err))
				require.Contains(t, clierror.Render(err), tc.wantMessage)
				require.NotContains(t, out+diagnostics+clierror.Render(err), tc.input)
				require.Empty(t, fake.RevokedAPIKeys)
				return
			}
			require.NoError(t, err)
			require.Equal(t, []string{tc.wantID}, fake.RevokedAPIKeys)
			require.Contains(t, out, tc.wantName)
			require.Contains(t, out, tc.wantID)
		})
	}
}
