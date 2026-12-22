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
	"time"
)

type User struct {
	Email  string `json:"email"`
	Status string `json:"status"`
}

// Workspace summarises a workspace the account can access. Workspaces scheduled for deletion stay
// in the list and keep their routes unavailable until they are restored.
type Workspace struct {
	ID                     string     `json:"id"`
	DisplayName            *string    `json:"display_name"`
	ProvisioningStatus     string     `json:"provisioning_status"`
	ScheduledForDeletionAt *time.Time `json:"scheduled_for_deletion_at"`
}

func (w Workspace) Name() string {
	if w.DisplayName != nil && *w.DisplayName != "" {
		return *w.DisplayName
	}
	return w.ID
}

func (w Workspace) ScheduledForDeletion() bool {
	return w.ScheduledForDeletionAt != nil
}

type WorkspacesResponse struct {
	Workspaces []Workspace `json:"workspaces"`
}

type WorkspaceDetails struct {
	Workspace    Workspace    `json:"workspace"`
	Connection   Connection   `json:"connection"`
	Placement    Placement    `json:"placement"`
	Provisioning Provisioning `json:"provisioning"`
}

type Connection struct {
	APIBaseURL string `json:"api_base_url"`
	AuthScheme string `json:"auth_scheme"`
}

type Placement struct {
	Provider string `json:"provider"`
	Region   string `json:"region"`
}

type Provisioning struct {
	Status    string     `json:"status"`
	UpdatedAt *time.Time `json:"updated_at"`
}

type TokenExchangeResponse struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// OIDCExchangeResponse is the short-lived data-plane credential issued for a
// verified CI OIDC token, with the endpoint it belongs to.
type OIDCExchangeResponse struct {
	AccessToken string    `json:"access_token"`
	TokenType   string    `json:"token_type"`
	ExpiresAt   time.Time `json:"expires_at"`
	WorkspaceID string    `json:"workspace_id"`
	Endpoint    string    `json:"endpoint"`
}

type CreateAPIKeyRequest struct {
	Name        string          `json:"name"`
	Tags        []string        `json:"tags"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Permissions json.RawMessage `json:"permissions,omitempty"`
}

type APIKey struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Tags        []string        `json:"tags"`
	Status      string          `json:"status"`
	CreatedBy   string          `json:"created_by"`
	CreatedAt   time.Time       `json:"created_at"`
	RevokedAt   *time.Time      `json:"revoked_at,omitempty"`
	ExpiresAt   *time.Time      `json:"expires_at,omitempty"`
	Key         string          `json:"key,omitempty"`
	Permissions json.RawMessage `json:"permissions,omitempty"`
}

type CreateWorkloadIdentityRequest struct {
	Name           string            `json:"name"`
	Issuer         string            `json:"issuer"`
	Subject        string            `json:"subject"`
	RequiredClaims map[string]string `json:"required_claims"`
	Permissions    json.RawMessage   `json:"permissions,omitempty"`
}

// UpdateWorkloadIdentityRequest changes a trust policy in place. Each field is
// omitted when nil, serialized as null when set to JSON null, and sent as the
// supplied JSON value otherwise.
type UpdateWorkloadIdentityRequest struct {
	RequiredClaims json.RawMessage `json:"required_claims,omitempty"`
	Permissions    json.RawMessage `json:"permissions,omitempty"`
}

type CreateWorkloadIdentityProviderRequest struct {
	Name      string   `json:"name"`
	Issuer    string   `json:"issuer"`
	Audiences []string `json:"audiences,omitempty"`
}

type DeleteWorkloadIdentityProviderRequest struct {
	Issuer string `json:"issuer"`
}

type WorkloadIdentityPolicy struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Issuer          string            `json:"issuer"`
	Audience        string            `json:"audience"`
	Subject         string            `json:"subject"`
	RequiredClaims  map[string]string `json:"required_claims,omitempty"`
	Permissions     json.RawMessage   `json:"permissions,omitempty"`
	CreatedBy       string            `json:"created_by"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	LastExchangedAt *time.Time        `json:"last_exchanged_at"`
}

type WorkloadIdentityProvider struct {
	Name      string   `json:"name"`
	Issuer    string   `json:"issuer"`
	Audiences []string `json:"audiences"`
	Custom    bool     `json:"custom"`
}
