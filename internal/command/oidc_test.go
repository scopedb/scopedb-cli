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
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/config"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/scopedb/scopedb-cli/internal/credential"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func oidcEnvironment() func(string) string {
	values := map[string]string{
		"SCOPEDB_WORKSPACE_ID": "ws-1",
		"SCOPEDB_OIDC_TOKEN":   "ci.jwt.token",
	}
	return func(name string) string { return values[name] }
}

func oidcExchangeFixture() controlplane.OIDCExchangeResponse {
	return controlplane.OIDCExchangeResponse{
		AccessToken: "oidc-key",
		TokenType:   "Bearer",
		ExpiresIn:   1800,
		ExpiresAt:   time.Now().Add(30 * time.Minute).UTC(),
		WorkspaceID: "ws-1",
		Endpoint:    "https://data.example.com",
	}
}

func TestQueryWithOIDCExchange(t *testing.T) {
	fake, _ := setupCLITest(t)
	fake.OIDCExchange = oidcExchangeFixture()

	var apiKeys []string
	out, diagnostics, err := runCommandWith(t, Dependencies{
		Getenv: oidcEnvironment(),
		HTTPClient: fake.dataClient(func(r *http.Request) (*http.Response, error) {
			apiKeys = append(apiKeys, r.Header.Get("Authorization"))
			return finishedQueryResponse(r), nil
		}),
	}, "--control-url", fake.URL, "query", "--format", "json", "SELECT 1 AS ready")
	require.NoError(t, err)
	require.JSONEq(t, `[{"ready":1}]`, out)
	require.Equal(t, 1, fake.OIDCExchanges)
	require.Equal(t, []string{"ci.jwt.token"}, fake.OIDCTokens)
	require.Equal(t, []string{"Bearer oidc-key"}, apiKeys)
	paths, pathErr := config.ResolvePaths()
	require.NoError(t, pathErr)
	_, statErr := os.Stat(paths.CredentialsFile)
	require.True(t, os.IsNotExist(statErr))
	require.NotContains(t, diagnostics, "oidc-key")
}

type keyringUnavailableStore struct{ err error }

func (s *keyringUnavailableStore) Load(string) (credential.State, error) {
	return credential.State{}, s.err
}
func (s *keyringUnavailableStore) Save(string, credential.State) error { return s.err }
func (s *keyringUnavailableStore) Delete(string) error                 { return s.err }

func TestQueryOIDCWithoutKeyring(t *testing.T) {
	fake, _ := setupCLITest(t)
	fake.OIDCExchange = oidcExchangeFixture()
	keyringFailure := &credential.KeyringError{Op: "read", Err: errors.New("no secret service")}

	var apiKeys []string
	out, _, err := runCommandWith(t, Dependencies{
		Getenv: oidcEnvironment(),
		CredentialStore: func(kind string, paths config.Paths) (credential.Store, error) {
			if kind == credential.SourceKeyring {
				return &keyringUnavailableStore{err: keyringFailure}, nil
			}
			return credential.NewPlaintextStore(paths.CredentialsFile), nil
		},
		HTTPClient: fake.dataClient(func(r *http.Request) (*http.Response, error) {
			apiKeys = append(apiKeys, r.Header.Get("Authorization"))
			return finishedQueryResponse(r), nil
		}),
	}, "--control-url", fake.URL, "query", "--format", "json", "SELECT 1 AS ready")
	require.NoError(t, err)
	require.JSONEq(t, `[{"ready":1}]`, out)
	require.Equal(t, 1, fake.OIDCExchanges)
	require.Equal(t, []string{"Bearer oidc-key"}, apiKeys)
}

func TestQueryOIDCLoginTakesPrecedence(t *testing.T) {
	fake, _ := setupDataPlaneLogin(t, "https://data.example.com")
	var apiKeys []string
	_, _, err := runCommandWith(t, Dependencies{
		Getenv: oidcEnvironment(),
		HTTPClient: fake.dataClient(func(r *http.Request) (*http.Response, error) {
			apiKeys = append(apiKeys, r.Header.Get("Authorization"))
			return finishedQueryResponse(r), nil
		}),
	}, "--control-url", fake.URL, "query", "--format", "json", "SELECT 1 AS ready")
	require.NoError(t, err)
	require.Zero(t, fake.OIDCExchanges)
	require.Equal(t, []string{"Bearer fixture-secret"}, apiKeys)
}

func TestQueryOIDCTokenWithoutWorkspace(t *testing.T) {
	fake, _ := setupCLITest(t)
	_, _, err := runCommandWith(t, Dependencies{
		Getenv: func(name string) string {
			if name == "SCOPEDB_OIDC_TOKEN" {
				return "ci.jwt.token"
			}
			return ""
		},
	}, "--control-url", fake.URL, "query", "SELECT 1")
	require.Error(t, err)
	require.Equal(t, clierror.ExitAuth, clierror.ExitCode(err))
	require.Contains(t, clierror.Render(err), "not logged in")
	require.Zero(t, fake.OIDCExchanges)
}

func TestQueryOIDCWorkspaceWithoutToken(t *testing.T) {
	fake, _ := setupCLITest(t)
	_, _, err := runCommandWith(t, Dependencies{
		Getenv: func(name string) string {
			if name == "SCOPEDB_WORKSPACE_ID" {
				return "ws-1"
			}
			return ""
		},
	}, "--control-url", fake.URL, "query", "SELECT 1")
	require.Error(t, err)
	require.Equal(t, clierror.ExitAuth, clierror.ExitCode(err))
	require.Contains(t, clierror.Render(err), "not logged in")
	require.Zero(t, fake.OIDCExchanges)
}

func TestQueryOIDCRejectedToken(t *testing.T) {
	fake, _ := setupCLITest(t)
	fake.OIDCExchangeStatus = http.StatusUnauthorized
	_, _, err := runCommandWith(t, Dependencies{
		Getenv: oidcEnvironment(),
	}, "--control-url", fake.URL, "query", "SELECT 1")
	require.Error(t, err)
	require.Equal(t, clierror.ExitAuth, clierror.ExitCode(err))
	rendered := clierror.Render(err)
	require.Contains(t, rendered, "OIDC token was rejected")
	require.Contains(t, rendered, "trust policies")
}

func TestDoctorWithOIDCExchange(t *testing.T) {
	fake, _ := setupCLITest(t)
	fake.OIDCExchange = oidcExchangeFixture()
	out, _, err := runCommandWith(t, Dependencies{
		Getenv: oidcEnvironment(),
		HTTPClient: fake.dataClient(func(r *http.Request) (*http.Response, error) {
			assert.Equal(t, "Bearer oidc-key", r.Header.Get("Authorization"))
			return finishedQueryResponse(r), nil
		}),
	}, "--control-url", fake.URL, "doctor", "--format", "json")
	require.NoError(t, err)
	require.Contains(t, out, "OIDC exchange")
	require.Equal(t, 1, fake.OIDCExchanges)
}

func expiredLoginOIDCFixture(t *testing.T) (*fakeControlPlane, *credential.PlaintextStore) {
	t.Helper()
	fake, store := setupDataPlaneLogin(t, "https://data.example.com")
	// The expired login selected a different workspace than the OIDC offer, so these
	// tests also cover falling back across workspaces once the login is dead.
	saveExpiredLogin(t, store, fake.URL, "ws-expired")
	fake.TokenStatus = http.StatusBadRequest
	fake.TokenError = "invalid_grant"
	fake.OIDCExchange = oidcExchangeFixture()
	return fake, store
}

func TestQueryFallsBackToOIDCWhenStoredLoginExpired(t *testing.T) {
	fake, _ := expiredLoginOIDCFixture(t)

	var apiKeys []string
	out, _, err := runCommandWith(t, Dependencies{
		Getenv: oidcEnvironment(),
		HTTPClient: fake.dataClient(func(r *http.Request) (*http.Response, error) {
			apiKeys = append(apiKeys, r.Header.Get("Authorization"))
			return finishedQueryResponse(r), nil
		}),
	}, "--control-url", fake.URL, "query", "--format", "json", "SELECT 1 AS ready")
	require.NoError(t, err, "an expired stored login must not block the OIDC exchange until the next run")
	require.JSONEq(t, `[{"ready":1}]`, out)
	require.Equal(t, 1, fake.OIDCExchanges)
	require.Equal(t, []string{"Bearer oidc-key"}, apiKeys)
}

func TestDoctorFallsBackToOIDCWhenStoredLoginExpired(t *testing.T) {
	fake, _ := expiredLoginOIDCFixture(t)

	var apiKeys []string
	out, _, err := runCommandWith(t, Dependencies{
		Getenv: oidcEnvironment(),
		HTTPClient: fake.dataClient(func(r *http.Request) (*http.Response, error) {
			apiKeys = append(apiKeys, r.Header.Get("Authorization"))
			return finishedQueryResponse(r), nil
		}),
	}, "--control-url", fake.URL, "doctor", "--format", "json")
	require.NoError(t, err)
	require.Contains(t, out, `"ok": true`)
	require.Contains(t, out, `"details": "stored login expired; using the CI OIDC exchange (workspace ws-1)"`)
	require.Contains(t, out, `"details": "https://data.example.com"`)
	require.Equal(t, 1, fake.OIDCExchanges)
	require.Equal(t, []string{"Bearer oidc-key"}, apiKeys)
}
