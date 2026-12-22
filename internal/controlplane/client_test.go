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

package controlplane

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientUserAndWorkspaceContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, "Bearer oat_token", request.Header.Get("Authorization"))
		assert.Equal(t, "scope/test", request.Header.Get("User-Agent"))
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/api/user":
			assert.Equal(t, http.MethodGet, request.Method)
			_, _ = writer.Write([]byte(`{"id":"user-1","email":"dev@example.com","status":"active","introduction":"","created_at":"2026-09-09T00:00:00Z","workspace_limit":3}`))
		case "/api/workspaces":
			assert.Equal(t, http.MethodGet, request.Method)
			_, _ = writer.Write([]byte(`{"workspaces":[{"id":"ws-1","display_name":"Production","provider":"aws","region":"us-east-1","provisioning_status":"ready","frozen_at":null},{"id":"ws-2","display_name":"Frozen","provisioning_status":"ready","frozen_at":"2026-12-01T10:00:00Z"},{"id":"ws-3","display_name":"Active","provisioning_status":"ready"}]}`))
		default:
			t.Errorf("unexpected request: %s %s", request.Method, request.URL.Path)
			http.NotFound(writer, request)
		}
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, "scope/test", server.Client())
	require.NoError(t, err)
	user, err := client.GetUser(t.Context(), "oat_token")
	require.NoError(t, err)
	require.Equal(t, "dev@example.com", user.Email)
	require.Equal(t, "active", user.Status)

	workspaces, err := client.ListWorkspaces(t.Context(), "oat_token")
	require.NoError(t, err)
	require.Len(t, workspaces, 3)
	require.Equal(t, "Production", workspaces[0].Name())
	require.False(t, workspaces[0].Frozen())
	require.Nil(t, workspaces[0].FrozenAt)
	require.True(t, workspaces[1].Frozen())
	require.Equal(t, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), *workspaces[1].FrozenAt)
	require.Equal(t, "Active", workspaces[2].Name())
	require.False(t, workspaces[2].Frozen())
	require.Nil(t, workspaces[2].FrozenAt)
}

func TestClientExchangesOIDCToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, http.MethodPost, request.Method)
		assert.Equal(t, "/api/workspaces/ws-1/workload-identity/exchange", request.URL.EscapedPath())
		assert.Equal(t, "Bearer ci.jwt.token", request.Header.Get("Authorization"))
		assert.Zero(t, request.ContentLength)
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		_, _ = writer.Write([]byte(`{"access_token":"sk_exchange","token_type":"Bearer","expires_in":1800,"expires_at":"2026-11-05T12:30:00Z","workspace_id":"ws-1","endpoint":"https://ws-1.data.example.com"}`))
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, "scope/test", server.Client())
	require.NoError(t, err)
	response, err := client.ExchangeOIDC(t.Context(), "ci.jwt.token", "ws-1")
	require.NoError(t, err)
	require.Equal(t, OIDCExchangeResponse{
		AccessToken: "sk_exchange",
		TokenType:   "Bearer",
		ExpiresAt:   time.Date(2026, 11, 5, 12, 30, 0, 0, time.UTC),
		WorkspaceID: "ws-1",
		Endpoint:    "https://ws-1.data.example.com",
	}, response)
}

func TestClientPreservesStructuredHTTPError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Retry-After", "7")
		writer.Header().Set("X-Request-ID", "header-request")
		writer.WriteHeader(http.StatusTooManyRequests)
		_, _ = writer.Write([]byte(`{"error":{"message":"slow down"},"request_id":"body-request"}`))
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, "", server.Client())
	require.NoError(t, err)
	err = client.Health(t.Context())
	var apiErr *Error
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, &Error{
		Status:     http.StatusTooManyRequests,
		Message:    "slow down",
		RequestID:  "body-request",
		Retryable:  true,
		RetryAfter: 7 * time.Second,
	}, apiErr)
}

func TestClientEscapesWorkspacePath(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, "/api/workspaces/a%20workspace", request.URL.EscapedPath())
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"workspace":{"id":"a workspace"},"connection":{},"placement":{},"provisioning":{"status":"pending"}}`))
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, "", server.Client())
	require.NoError(t, err)
	_, err = client.GetWorkspace(t.Context(), "token", "a workspace")
	require.NoError(t, err)
}

func TestClientUpdatesWorkloadIdentity(t *testing.T) {
	for _, tc := range []struct {
		name     string
		request  UpdateWorkloadIdentityRequest
		wantBody string
	}{
		{
			name:     "permissions only",
			request:  UpdateWorkloadIdentityRequest{Permissions: json.RawMessage(`{"rules":[{"effect":"allow"}]}`)},
			wantBody: `{"permissions":{"rules":[{"effect":"allow"}]}}`,
		},
		{
			name:     "reset permissions",
			request:  UpdateWorkloadIdentityRequest{Permissions: json.RawMessage(`null`)},
			wantBody: `{"permissions":null}`,
		},
		{
			name:     "required claims only",
			request:  UpdateWorkloadIdentityRequest{RequiredClaims: json.RawMessage(`{"environment":"production"}`)},
			wantBody: `{"required_claims":{"environment":"production"}}`,
		},
		{
			name:     "clear required claims",
			request:  UpdateWorkloadIdentityRequest{RequiredClaims: json.RawMessage(`null`)},
			wantBody: `{"required_claims":null}`,
		},
		{
			name: "permissions and required claims",
			request: UpdateWorkloadIdentityRequest{
				RequiredClaims: json.RawMessage(`{"environment":"production"}`),
				Permissions:    json.RawMessage(`{"rules":[]}`),
			},
			wantBody: `{"required_claims":{"environment":"production"},"permissions":{"rules":[]}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				assert.Equal(t, http.MethodPatch, request.Method)
				assert.Equal(t, "/api/workspaces/ws-1/workload-identities/wli%2F1%202", request.URL.EscapedPath())
				assert.Equal(t, "Bearer session-secret", request.Header.Get("Authorization"))
				assert.Equal(t, "application/json", request.Header.Get("Content-Type"))
				body, err := io.ReadAll(request.Body)
				assert.NoError(t, err)
				assert.Equal(t, tc.wantBody, string(body))
				writer.Header().Set("Content-Type", "application/json")
				_, _ = writer.Write([]byte(`{"id":"wli/1 2","workspace_id":"ws-1","name":"ci","issuer":"https://issuer.example.com","audience":"scopedb","subject":"repo:acme/app","required_claims":{"environment":"production"},"permissions":{"rules":[]},"created_by":"owner@example.com","created_at":"2026-12-01T02:03:04Z","updated_at":"2026-12-02T03:04:05Z","last_exchanged_at":null}`))
			}))
			t.Cleanup(server.Close)

			client, err := NewClient(server.URL, "scope/test", server.Client())
			require.NoError(t, err)
			policy, err := client.UpdateWorkloadIdentity(t.Context(), "session-secret", "ws-1", "wli/1 2", tc.request)
			require.NoError(t, err)
			require.Equal(t, WorkloadIdentityPolicy{
				ID: "wli/1 2", Name: "ci", Issuer: "https://issuer.example.com",
				Audience: "scopedb", Subject: "repo:acme/app",
				RequiredClaims: map[string]string{"environment": "production"},
				Permissions:    json.RawMessage(`{"rules":[]}`),
				CreatedBy:      "owner@example.com",
				CreatedAt:      time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC),
				UpdatedAt:      time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC),
			}, policy)
		})
	}
}

func TestClientRevokesAPIKeyByID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, http.MethodDelete, request.Method)
		assert.Equal(t, "/api/workspaces/ws-1/api-keys/sk_abc", request.URL.EscapedPath())
		assert.Equal(t, "Bearer session-secret", request.Header.Get("Authorization"))
		writer.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, "", server.Client())
	require.NoError(t, err)
	require.NoError(t, client.RevokeAPIKey(t.Context(), "session-secret", "ws-1", "sk_abc"))
}

func TestClientListsWorkloadIdentityManagementResources(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.Equal(t, http.MethodGet, request.Method)
		assert.Equal(t, "Bearer session-secret", request.Header.Get("Authorization"))
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.EscapedPath() {
		case "/api/workspaces/ws-1/workload-identities":
			_, _ = writer.Write([]byte(`[{"id":"wli-1","workspace_id":"ws-1","name":"ci","issuer":"https://issuer.example.com","audience":"scopedb","subject":"repo:acme/app","required_claims":{"environment":"production"},"permissions":[{"resource":"table"}],"created_by":"owner@example.com","created_at":"2026-12-01T02:03:04Z","updated_at":"2026-12-02T03:04:05Z","last_exchanged_at":"2026-12-03T04:05:06Z"}]`))
		case "/api/workspaces/ws-1/workload-identities/providers":
			_, _ = writer.Write([]byte(`[{"name":"GitHub","issuer":"https://token.actions.githubusercontent.com","audience":"scopedb","audiences":["scopedb"],"custom":false},{"name":"Raft","issuer":"https://api.raft.build/oidc/team","audience":"scopedb","audiences":["scopedb","other"],"custom":true}]`))
		default:
			t.Errorf("unexpected request: %s %s", request.Method, request.URL.Path)
			http.NotFound(writer, request)
		}
	}))
	t.Cleanup(server.Close)

	client, err := NewClient(server.URL, "scope/test", server.Client())
	require.NoError(t, err)

	policies, err := client.ListWorkloadIdentities(t.Context(), "session-secret", "ws-1")
	require.NoError(t, err)
	require.Equal(t, []WorkloadIdentityPolicy{{
		ID: "wli-1", Name: "ci", Issuer: "https://issuer.example.com",
		Audience: "scopedb", Subject: "repo:acme/app", RequiredClaims: map[string]string{"environment": "production"},
		Permissions: json.RawMessage(`[{"resource":"table"}]`), CreatedBy: "owner@example.com",
		CreatedAt:       time.Date(2026, 12, 1, 2, 3, 4, 0, time.UTC),
		UpdatedAt:       time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC),
		LastExchangedAt: func() *time.Time { value := time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC); return &value }(),
	}}, policies)

	providers, err := client.ListWorkloadIdentityProviders(t.Context(), "session-secret", "ws-1")
	require.NoError(t, err)
	require.Equal(t, []WorkloadIdentityProvider{
		{Name: "GitHub", Issuer: "https://token.actions.githubusercontent.com", Audiences: []string{"scopedb"}, Custom: false},
		{Name: "Raft", Issuer: "https://api.raft.build/oidc/team", Audiences: []string{"scopedb", "other"}, Custom: true},
	}, providers)
}

func TestDiscoverOAuthValidatesMetadata(t *testing.T) {
	metadata := func(writer http.ResponseWriter, issuuer, token string) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"issuer":"` + issuuer + `","authorization_endpoint":"` + issuuer + `/oauth/authorize","device_authorization_endpoint":"` + issuuer + `/oauth/device/authorization","token_endpoint":"` + token + `","revocation_endpoint":"` + issuuer + `/oauth/revoke","code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}`))
	}
	for _, tc := range []struct {
		name      string
		issuer    func(string) string
		token     func(string) string
		wantError string
	}{
		{"valid", func(u string) string { return u }, func(u string) string { return u + "/oauth/token" }, ""},
		{"foreign issuer", func(string) string { return "https://elsewhere.example.com" }, func(u string) string { return u + "/oauth/token" }, "issuer"},
		{"foreign token endpoint", func(u string) string { return u }, func(string) string { return "https://elsewhere.example.com/oauth/token" }, "token_endpoint"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var base string
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				assert.Equal(t, metadataPath, request.URL.Path)
				metadata(writer, tc.issuer(base), tc.token(base))
			}))
			t.Cleanup(server.Close)
			base = server.URL

			client, err := NewClient(server.URL, "", server.Client())
			require.NoError(t, err)
			oauth, err := client.DiscoverOAuth(t.Context())
			if tc.wantError == "" {
				require.NoError(t, err)
				require.Equal(t, server.URL, oauth.Issuer())
			} else {
				require.ErrorContains(t, err, tc.wantError)
			}
		})
	}
}

func TestOAuthTokenRequestsUseTheFormContract(t *testing.T) {
	forms := make(chan url.Values, 4)
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.NoError(t, request.ParseForm())
		forms <- request.PostForm
		assert.Equal(t, "application/x-www-form-urlencoded", request.Header.Get("Content-Type"))
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"access_token":"oat_new","token_type":"Bearer","expires_in":3600,"refresh_token":"ort_new","refresh_token_expires_in":1209600,"scope":"platform"}`))
	}))
	t.Cleanup(server.Close)

	oauth := newOAuth(AuthorizationServerMetadata{
		Issuer:             server.URL,
		TokenEndpoint:      server.URL + "/oauth/token",
		RevocationEndpoint: server.URL + "/oauth/revoke",
	}, "", server.Client())

	_, err := oauth.ExchangeAuthorizationCode(t.Context(), "code-1", "http://127.0.0.1:1/callback", "verifier-1")
	require.NoError(t, err)
	form := <-forms
	assert.Equal(t, "authorization_code", form.Get("grant_type"))
	assert.Equal(t, ClientID, form.Get("client_id"))
	assert.Equal(t, "code-1", form.Get("code"))
	assert.Equal(t, "verifier-1", form.Get("code_verifier"))
	assert.Equal(t, "http://127.0.0.1:1/callback", form.Get("redirect_uri"))

	_, err = oauth.RefreshToken(t.Context(), "ort_old")
	require.NoError(t, err)
	form = <-forms
	assert.Equal(t, "refresh_token", form.Get("grant_type"))
	assert.Equal(t, "ort_old", form.Get("refresh_token"))

	_, err = oauth.PollDeviceAuthorization(t.Context(), "device-1")
	require.NoError(t, err)
	form = <-forms
	assert.Equal(t, GrantTypeDeviceCode, form.Get("grant_type"))
	assert.Equal(t, "device-1", form.Get("device_code"))
}

func TestOAuthErrorCarriesTheProtocolCode(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("X-Request-ID", "device-request")
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = writer.Write([]byte(`{"error":"authorization_pending","error_description":"the user has not approved the request yet"}`))
	}))
	t.Cleanup(server.Close)

	oauth := newOAuth(AuthorizationServerMetadata{TokenEndpoint: server.URL + "/oauth/token"}, "", server.Client())
	_, err := oauth.PollDeviceAuthorization(t.Context(), "device-1")
	var protocol *OAuthError
	require.ErrorAs(t, err, &protocol)
	require.Equal(t, "authorization_pending", protocol.Code)
	require.Equal(t, "the user has not approved the request yet", protocol.Description)
	require.Equal(t, "device-request", protocol.RequestID)
	require.False(t, protocol.Retryable)
}

func TestOAuthRevocationPostsTheToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		assert.NoError(t, request.ParseForm())
		assert.Equal(t, "/oauth/revoke", request.URL.Path)
		assert.Equal(t, "ort_old", request.PostForm.Get("token"))
		assert.Equal(t, ClientID, request.PostForm.Get("client_id"))
		writer.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	oauth := newOAuth(AuthorizationServerMetadata{RevocationEndpoint: server.URL + "/oauth/revoke"}, "", server.Client())
	require.NoError(t, oauth.RevokeToken(t.Context(), "ort_old"))
	require.NoError(t, oauth.RevokeToken(t.Context(), ""))
}
