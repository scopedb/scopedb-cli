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
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/config"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/scopedb/scopedb-cli/internal/credential"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	keyring "github.com/zalando/go-keyring"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fakeControlPlane struct {
	t      *testing.T
	Server *httptest.Server
	URL    string

	AccessToken           string
	RefreshToken          string
	RefreshedAccessToken  string
	RefreshedRefreshToken string
	AuthorizationCode     string
	Device                controlplane.DeviceAuthorization
	DeviceOutcomes        []string

	User                      controlplane.User
	Workspaces                []controlplane.Workspace
	Details                   map[string]controlplane.WorkspaceDetails
	Exchange                  controlplane.TokenExchangeResponse
	APIKeys                   []controlplane.APIKey
	APIKeyRequests            []controlplane.CreateAPIKeyRequest
	APIKeyRequestBodies       [][]byte
	RevokedAPIKeys            []string
	WorkloadIdentityPolicies  []controlplane.WorkloadIdentityPolicy
	WorkloadIdentityProviders []controlplane.WorkloadIdentityProvider

	WorkloadIdentityRequestBodies         [][]byte
	WorkloadIdentityUpdatePaths           []string
	WorkloadIdentityUpdateBodies          [][]byte
	WorkloadIdentityUpdateStatus          int
	WorkloadIdentityUpdateError           string
	WorkloadIdentityDeletePaths           []string
	DeletedWorkloadIdentities             []string
	WorkloadIdentityProviderRequestBodies [][]byte
	WorkloadIdentityProviderDeleteBodies  [][]byte

	TokenResponseMutate func(*controlplane.TokenSet)

	OIDCExchange       controlplane.OIDCExchangeResponse
	OIDCExchangeStatus int
	OIDCRequestID      string
	OIDCExchanges      int
	OIDCTokens         []string

	Issuer         string
	MetadataMutate func(*controlplane.AuthorizationServerMetadata)
	TokenStatus    int
	TokenError     string
	HealthStatus   int
	RevokedStatus  int

	AuthorizationQuery url.Values
	TokenForms         []url.Values
	RevokedTokens      []string
	ExchangeCalls      int
	Refreshes          int
	DevicePolls        int
	mu                 sync.Mutex
}

func newFakeControlPlane(t *testing.T) *fakeControlPlane {
	t.Helper()
	fake := &fakeControlPlane{
		t:                     t,
		AccessToken:           "oat_access",
		RefreshToken:          "ort_refresh",
		RefreshedAccessToken:  "oat_access",
		RefreshedRefreshToken: "ort_refresh",
		AuthorizationCode:     "code-1",
		Device: controlplane.DeviceAuthorization{
			DeviceCode:              "device-1",
			UserCode:                "BCDF-GHJK-LMNP",
			VerificationURI:         "https://console.example.com/oauth/device",
			VerificationURIComplete: "https://console.example.com/oauth/device#user_code=BCDF-GHJK-LMNP",
			ExpiresIn:               600,
		},
		User:    controlplane.User{Email: "dev@example.com", Status: "active"},
		Details: map[string]controlplane.WorkspaceDetails{},
	}
	fake.Server = httptest.NewServer(http.HandlerFunc(fake.serve))
	fake.URL = fake.Server.URL
	fake.Issuer = fake.Server.URL
	t.Cleanup(fake.Server.Close)
	return fake
}

func (f *fakeControlPlane) metadata() controlplane.AuthorizationServerMetadata {
	metadata := controlplane.AuthorizationServerMetadata{
		Issuer:                      f.Issuer,
		AuthorizationEndpoint:       f.URL + "/oauth/authorize",
		DeviceAuthorizationEndpoint: f.URL + "/oauth/device/authorization",
		TokenEndpoint:               f.URL + "/oauth/token",
		RevocationEndpoint:          f.URL + "/oauth/revoke",
	}
	if f.MetadataMutate != nil {
		f.MetadataMutate(&metadata)
	}
	return metadata
}

func (f *fakeControlPlane) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/.well-known/oauth-authorization-server":
		f.writeJSON(w, http.StatusOK, f.metadata())
	case r.URL.Path == "/oauth/token":
		f.serveToken(w, r)
	case r.URL.Path == "/oauth/revoke":
		assert.NoError(f.t, r.ParseForm())
		f.mu.Lock()
		f.RevokedTokens = append(f.RevokedTokens, r.PostForm.Get("token"))
		f.mu.Unlock()
		status := f.RevokedStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
	case r.URL.Path == "/oauth/device/authorization":
		f.writeJSON(w, http.StatusOK, f.Device)
	case r.URL.Path == "/api/user":
		f.writeJSON(w, http.StatusOK, f.User)
	case r.URL.Path == "/api/workspaces" && r.Method == http.MethodGet:
		f.writeJSON(w, http.StatusOK, controlplane.WorkspacesResponse{Workspaces: f.workspaces()})
	case r.URL.Path == "/livez":
		status := f.HealthStatus
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
	case strings.HasPrefix(r.URL.Path, "/api/workspaces/"):
		f.serveWorkspace(w, r)
	default:
		f.t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func (f *fakeControlPlane) serveWorkspace(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/workspaces/")
	if strings.HasSuffix(path, "/workload-identity/exchange") {
		f.mu.Lock()
		f.OIDCExchanges++
		f.OIDCTokens = append(f.OIDCTokens, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		status := f.OIDCExchangeStatus
		requestID := f.OIDCRequestID
		f.mu.Unlock()
		if requestID != "" {
			w.Header().Set("X-Request-ID", requestID)
		}
		if status != 0 {
			f.writeJSON(w, status, map[string]string{"message": "the OIDC token was rejected"})
			return
		}
		f.writeJSON(w, http.StatusOK, f.OIDCExchange)
		return
	}
	if strings.HasSuffix(path, "/token-exchange") {
		f.mu.Lock()
		f.ExchangeCalls++
		f.mu.Unlock()
		f.writeJSON(w, http.StatusOK, f.Exchange)
		return
	}
	parts := strings.SplitN(path, "/", 2)
	if len(parts) == 2 && parts[1] == "api-keys" {
		f.serveAPIKeys(w, r)
		return
	}
	if len(parts) == 2 && parts[1] == "workload-identities" {
		f.serveWorkloadIdentities(w, r)
		return
	}
	if len(parts) == 2 && parts[1] == "workload-identities/providers" {
		f.serveWorkloadIdentityProviders(w, r)
		return
	}
	if len(parts) == 2 && parts[1] == "workload-identities/providers/delete" {
		f.serveWorkloadIdentityProviderDelete(w, r)
		return
	}
	if len(parts) == 2 && strings.HasPrefix(parts[1], "workload-identities/") {
		id := strings.TrimPrefix(parts[1], "workload-identities/")
		if r.Method == http.MethodPatch {
			f.serveWorkloadIdentityUpdate(w, r, id)
			return
		}
		f.serveWorkloadIdentityDelete(w, r, id)
		return
	}
	if len(parts) == 2 && strings.HasPrefix(parts[1], "api-keys/") {
		if !assert.Equal(f.t, http.MethodDelete, r.Method) {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		f.mu.Lock()
		f.RevokedAPIKeys = append(f.RevokedAPIKeys, strings.TrimPrefix(parts[1], "api-keys/"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	details, ok := f.Details[path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	f.writeJSON(w, http.StatusOK, details)
}

func (f *fakeControlPlane) serveAPIKeys(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		keys := make([]controlplane.APIKey, len(f.APIKeys))
		copy(keys, f.APIKeys)
		f.writeJSON(w, http.StatusOK, keys)
	case http.MethodPost:
		body, err := io.ReadAll(r.Body)
		assert.NoError(f.t, err)
		var request controlplane.CreateAPIKeyRequest
		assert.NoError(f.t, json.Unmarshal(body, &request))
		f.mu.Lock()
		f.APIKeyRequests = append(f.APIKeyRequests, request)
		f.APIKeyRequestBodies = append(f.APIKeyRequestBodies, body)
		f.mu.Unlock()
		expiresAt := request.ExpiresAt
		f.writeJSON(w, http.StatusCreated, controlplane.APIKey{
			ID: "key-new", Name: request.Name, Tags: request.Tags, Status: "active",
			CreatedAt: time.Now().UTC(), ExpiresAt: &expiresAt, Key: "secret-key",
			Permissions: request.Permissions,
		})
	default:
		f.t.Errorf("unexpected API key method: %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

func (f *fakeControlPlane) serveWorkloadIdentities(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		policies := make([]controlplane.WorkloadIdentityPolicy, len(f.WorkloadIdentityPolicies))
		copy(policies, f.WorkloadIdentityPolicies)
		f.writeJSON(w, http.StatusOK, policies)
	case http.MethodPost:
		body, err := io.ReadAll(r.Body)
		assert.NoError(f.t, err)
		var request controlplane.CreateWorkloadIdentityRequest
		assert.NoError(f.t, json.Unmarshal(body, &request))
		f.mu.Lock()
		f.WorkloadIdentityRequestBodies = append(f.WorkloadIdentityRequestBodies, body)
		f.mu.Unlock()
		now := time.Now().UTC()
		f.writeJSON(w, http.StatusCreated, controlplane.WorkloadIdentityPolicy{
			ID: "wli-new", Name: request.Name, Issuer: request.Issuer,
			Audience: "scopedb", Subject: request.Subject, RequiredClaims: request.RequiredClaims,
			Permissions: request.Permissions, CreatedBy: "owner@example.com", CreatedAt: now, UpdatedAt: now,
		})
	default:
		f.t.Errorf("unexpected workload identity method: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeControlPlane) serveWorkloadIdentityProviders(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		providers := make([]controlplane.WorkloadIdentityProvider, len(f.WorkloadIdentityProviders))
		copy(providers, f.WorkloadIdentityProviders)
		f.writeJSON(w, http.StatusOK, providers)
	case http.MethodPost:
		body, err := io.ReadAll(r.Body)
		assert.NoError(f.t, err)
		var request controlplane.CreateWorkloadIdentityProviderRequest
		assert.NoError(f.t, json.Unmarshal(body, &request))
		f.mu.Lock()
		f.WorkloadIdentityProviderRequestBodies = append(f.WorkloadIdentityProviderRequestBodies, body)
		f.mu.Unlock()
		audiences := request.Audiences
		if len(audiences) == 0 {
			audiences = []string{"https://oauth.example.com"}
		}
		f.writeJSON(w, http.StatusCreated, controlplane.WorkloadIdentityProvider{
			Name: request.Name, Issuer: request.Issuer, Audiences: audiences, Custom: true,
		})
	default:
		f.t.Errorf("unexpected workload identity provider method: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (f *fakeControlPlane) serveWorkloadIdentityUpdate(w http.ResponseWriter, r *http.Request, id string) {
	if !assert.Equal(f.t, http.MethodPatch, r.Method) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	require.NoError(f.t, err)
	f.mu.Lock()
	f.WorkloadIdentityUpdatePaths = append(f.WorkloadIdentityUpdatePaths, r.URL.EscapedPath())
	f.WorkloadIdentityUpdateBodies = append(f.WorkloadIdentityUpdateBodies, body)
	status := f.WorkloadIdentityUpdateStatus
	message := f.WorkloadIdentityUpdateError
	f.mu.Unlock()
	if status != 0 {
		if message == "" {
			message = http.StatusText(status)
		}
		f.writeJSON(w, status, map[string]any{"error": map[string]string{"message": message}})
		return
	}
	var wire map[string]json.RawMessage
	require.NoError(f.t, json.Unmarshal(body, &wire))
	var policy controlplane.WorkloadIdentityPolicy
	found := false
	for _, candidate := range f.WorkloadIdentityPolicies {
		if candidate.ID == id {
			policy = candidate
			found = true
			break
		}
	}
	if !found {
		f.writeJSON(w, http.StatusOK, controlplane.WorkloadIdentityPolicy{ID: id})
		return
	}
	if raw, ok := wire["permissions"]; ok {
		if string(raw) == "null" {
			policy.Permissions = nil
		} else {
			policy.Permissions = raw
		}
	}
	if raw, ok := wire["required_claims"]; ok {
		if string(raw) == "null" {
			policy.RequiredClaims = nil
		} else {
			var claims map[string]string
			require.NoError(f.t, json.Unmarshal(raw, &claims))
			policy.RequiredClaims = claims
		}
	}
	f.writeJSON(w, http.StatusOK, policy)
}

func (f *fakeControlPlane) serveWorkloadIdentityDelete(w http.ResponseWriter, r *http.Request, id string) {
	if !assert.Equal(f.t, http.MethodDelete, r.Method) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	f.mu.Lock()
	f.WorkloadIdentityDeletePaths = append(f.WorkloadIdentityDeletePaths, r.URL.EscapedPath())
	f.DeletedWorkloadIdentities = append(f.DeletedWorkloadIdentities, id)
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeControlPlane) serveWorkloadIdentityProviderDelete(w http.ResponseWriter, r *http.Request) {
	if !assert.Equal(f.t, http.MethodPost, r.Method) {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(r.Body)
	assert.NoError(f.t, err)
	var request controlplane.DeleteWorkloadIdentityProviderRequest
	assert.NoError(f.t, json.Unmarshal(body, &request))
	f.mu.Lock()
	f.WorkloadIdentityProviderDeleteBodies = append(f.WorkloadIdentityProviderDeleteBodies, body)
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeControlPlane) serveToken(w http.ResponseWriter, r *http.Request) {
	assert.NoError(f.t, r.ParseForm())
	form := url.Values{}
	for key, values := range r.PostForm {
		form[key] = values
	}
	f.mu.Lock()
	f.TokenForms = append(f.TokenForms, form)
	if form.Get("grant_type") == "refresh_token" {
		f.Refreshes++
	}
	f.mu.Unlock()

	if f.TokenStatus != 0 {
		code := f.TokenError
		if code == "" {
			code = "server_error"
		}
		f.writeJSON(w, f.TokenStatus, map[string]string{"error": code, "error_description": code})
		return
	}
	switch form.Get("grant_type") {
	case "authorization_code":
		challenge := f.AuthorizationQuery.Get("code_challenge")
		if challenge == "" || challenge != challengeFor(form.Get("code_verifier")) {
			f.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "the code_verifier does not match"})
			return
		}
		if form.Get("code") != f.AuthorizationCode {
			f.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "the code is unknown"})
			return
		}
		f.writeJSON(w, http.StatusOK, f.tokenSet(f.AccessToken, f.RefreshToken))
	case "refresh_token":
		if form.Get("refresh_token") != f.RefreshToken {
			f.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "the refresh token is unknown"})
			return
		}
		f.writeJSON(w, http.StatusOK, f.tokenSet(f.RefreshedAccessToken, f.RefreshedRefreshToken))
	case controlplane.GrantTypeDeviceCode:
		f.mu.Lock()
		index := f.DevicePolls
		f.DevicePolls++
		f.mu.Unlock()
		outcome := ""
		if index < len(f.DeviceOutcomes) {
			outcome = f.DeviceOutcomes[index]
		}
		if outcome != "" {
			f.writeJSON(w, http.StatusBadRequest, map[string]string{"error": outcome, "error_description": outcome})
			return
		}
		f.writeJSON(w, http.StatusOK, f.tokenSet(f.AccessToken, f.RefreshToken))
	default:
		f.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (f *fakeControlPlane) tokenSet(access, refresh string) controlplane.TokenSet {
	set := controlplane.TokenSet{
		AccessToken:           access,
		ExpiresIn:             3600,
		RefreshToken:          refresh,
		RefreshTokenExpiresIn: 1209600,
	}
	if f.TokenResponseMutate != nil {
		f.TokenResponseMutate(&set)
	}
	return set
}

func (f *fakeControlPlane) workspaces() []controlplane.Workspace {
	if f.Workspaces == nil {
		return []controlplane.Workspace{}
	}
	return f.Workspaces
}

func (f *fakeControlPlane) writeJSON(w http.ResponseWriter, status int, body any) {
	w.WriteHeader(status)
	assert.NoError(f.t, json.NewEncoder(w).Encode(body))
}

func (f *fakeControlPlane) authorizationURL(t *testing.T) func(string) error {
	t.Helper()
	return func(target string) error {
		parsed, err := url.Parse(target)
		require.NoError(t, err)
		f.AuthorizationQuery = parsed.Query()
		callback, err := url.Parse(parsed.Query().Get("redirect_uri"))
		require.NoError(t, err)
		query := callback.Query()
		query.Set("code", f.AuthorizationCode)
		query.Set("state", parsed.Query().Get("state"))
		query.Set("iss", f.Issuer)
		callback.RawQuery = query.Encode()
		response, err := http.Get(callback.String())
		if err != nil {
			return err
		}
		return response.Body.Close()
	}
}

func workspaceFixture(id, name string) controlplane.Workspace {
	return controlplane.Workspace{
		ID:                 id,
		DisplayName:        &name,
		ProvisioningStatus: "ready",
	}
}

func scheduledForDeletionFixture(id, name string) controlplane.Workspace {
	workspace := workspaceFixture(id, name)
	deadline := time.Now().Add(time.Hour)
	workspace.ScheduledForDeletionAt = &deadline
	return workspace
}

func profileKeyFor(controlURL string) string {
	digest := sha256.Sum256([]byte(controlURL))
	return hex.EncodeToString(digest[:])
}

func challengeFor(verifier string) string {
	digest := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func setupCLITest(t *testing.T) (*fakeControlPlane, *credential.PlaintextStore) {
	t.Helper()
	fake := newFakeControlPlane(t)
	t.Setenv("SCOPEDB_HOME", t.TempDir())
	t.Setenv("SCOPEDB_CONTROL_URL", fake.URL)
	t.Setenv("SCOPEDB_CONSOLE_URL", "")
	keyring.MockInit()
	t.Cleanup(keyring.MockInit)
	paths, err := config.ResolvePaths()
	require.NoError(t, err)
	return fake, credential.NewPlaintextStore(paths.CredentialsFile)
}

func saveStoredLogin(t *testing.T, store *credential.PlaintextStore, controlURL, workspaceID string) credential.State {
	t.Helper()
	return saveLogin(t, store, controlURL, workspaceID, time.Now().Add(time.Hour), time.Now().Add(24*time.Hour))
}

func saveExpiredLogin(t *testing.T, store *credential.PlaintextStore, controlURL, workspaceID string) credential.State {
	t.Helper()
	return saveLogin(t, store, controlURL, workspaceID, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
}

func saveLogin(t *testing.T, store *credential.PlaintextStore, controlURL, workspaceID string, accessExpiresAt, refreshExpiresAt time.Time) credential.State {
	t.Helper()
	state := credential.State{
		AccessToken:           "oat_access",
		AccessTokenExpiresAt:  accessExpiresAt,
		RefreshToken:          "ort_refresh",
		RefreshTokenExpiresAt: refreshExpiresAt,
		WorkspaceID:           workspaceID,
	}
	require.NoError(t, store.Save(controlURL, state))
	return state
}

func setupDataPlaneLogin(t *testing.T, endpoint string) (*fakeControlPlane, *credential.PlaintextStore) {
	t.Helper()
	fake, store := setupCLITest(t)
	fake.Workspaces = []controlplane.Workspace{workspaceFixture("ws-1", "Alpha")}
	fake.Details["ws-1"] = controlplane.WorkspaceDetails{
		Workspace:    fake.Workspaces[0],
		Connection:   controlplane.Connection{APIBaseURL: endpoint},
		Provisioning: controlplane.Provisioning{Status: "ready"},
	}
	fake.Exchange = controlplane.TokenExchangeResponse{
		AccessToken: "fixture-secret", TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour).UTC(),
	}
	saveStoredLogin(t, store, fake.URL, "ws-1")
	return fake, store
}

func (f *fakeControlPlane) dataClient(data roundTripFunc) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.String(), f.URL+"/") {
			return http.DefaultTransport.RoundTrip(r)
		}
		return data(r)
	})}
}

func runFakeCommand(t *testing.T, fake *fakeControlPlane, args ...string) (string, string, error) {
	t.Helper()
	return runCommandWith(t, Dependencies{OpenURL: fake.authorizationURL(t)}, append([]string{"--control-url", fake.URL}, args...)...)
}

func runCommand(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return runCommandWith(t, Dependencies{}, args...)
}

func runCommandWith(t *testing.T, deps Dependencies, args ...string) (string, string, error) {
	t.Helper()
	var out, diagnostics bytes.Buffer
	deps.Out, deps.ErrOut = &out, &diagnostics
	if deps.In == nil {
		deps.In = strings.NewReader("")
	}
	if deps.Getenv == nil {
		deps.Getenv = func(string) string { return "" }
	}
	if deps.Sleep == nil {
		deps.Sleep = func(time.Duration) {}
	}
	root := NewRoot(deps)
	root.SetArgs(args)
	err := NormalizeError(root.ExecuteContext(t.Context()))
	rendered := out.String() + diagnostics.String()
	if err != nil {
		rendered += clierror.Render(err)
	}
	for _, secret := range []string{"oat_access", "ort_refresh", "code-1", "device-1", "oat_rotated", "ort_rotated", "private-access-secret", "private-refresh-secret", "legacy-secret", "ci.jwt.token", "oidc-key"} {
		require.NotContains(t, rendered, secret)
	}
	return out.String(), diagnostics.String(), err
}

type loginScenario struct {
	input           string
	inputTerminal   bool
	errorTerminal   bool
	getenv          func(string) string
	credentialStore func(string, config.Paths) (credential.Store, error)
	openURL         func(string) error
	args            []string
}

func runLoginScenario(t *testing.T, fake *fakeControlPlane, scenario loginScenario) (string, string, error) {
	t.Helper()
	if scenario.openURL == nil {
		scenario.openURL = fake.authorizationURL(t)
	}
	args := scenario.args
	if len(args) == 0 || args[0] != "auth" {
		args = append([]string{"auth", "login", "--insecure-storage"}, args...)
	}
	return runCommandWith(t, Dependencies{
		In: strings.NewReader(scenario.input), Getenv: scenario.getenv,
		OpenURL: scenario.openURL, CredentialStore: scenario.credentialStore,
		IsInputTerminal: func() bool { return scenario.inputTerminal },
		IsErrorTerminal: func() bool { return scenario.errorTerminal },
	}, append([]string{"--control-url", fake.URL}, args...)...)
}

func runInteractiveCommand(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return runCommandWith(t, Dependencies{
		In:              strings.NewReader("\r"),
		IsInputTerminal: func() bool { return true },
		IsErrorTerminal: func() bool { return true },
	}, args...)
}

func runDeviceLogin(t *testing.T, fake *fakeControlPlane, flags ...string) (string, string, error) {
	t.Helper()
	args := append([]string{"auth", "login", "--insecure-storage", "--use-device-code", "--no-browser"}, flags...)
	return runLoginScenario(t, fake, loginScenario{
		inputTerminal: true,
		errorTerminal: true,
		args:          args,
	})
}

func runInteractiveLogin(t *testing.T, fake *fakeControlPlane, input string, flags ...string) (string, string, error) {
	t.Helper()
	args := append([]string{"auth", "login", "--insecure-storage"}, flags...)
	return runLoginScenario(t, fake, loginScenario{
		input:         input,
		inputTerminal: true,
		errorTerminal: true,
		args:          args,
	})
}
