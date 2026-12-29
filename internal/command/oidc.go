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
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/scopedb/scopedb-cli/internal/clierror"
	"github.com/scopedb/scopedb-cli/internal/controlplane"
	"github.com/scopedb/scopedb-cli/internal/output"
	"github.com/spf13/cobra"
)

func (a *app) newOIDCCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "oidc",
		Short: "Manage OpenID Connect trust policies and providers",
		Long:  "Manage and inspect OpenID Connect trust policies and providers for the current workspace. Register a custom provider before referencing its issuer in a trust policy. These commands require a workspace owner login.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	command.AddCommand(a.newOIDCTrustPolicyCommand(), a.newOIDCProviderCommand())
	return command
}

func (a *app) newOIDCTrustPolicyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "trust-policy",
		Short: "Manage OpenID Connect trust policies",
		Long:  "Manage and inspect OpenID Connect trust policies in the current workspace. These policies are called workload identities in the API. A policy's issuer must already be available as a built-in provider or a custom provider registered with 'scope oidc provider create'. These commands require a workspace owner login.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	command.AddCommand(
		a.newOIDCTrustPolicyListCommand(),
		a.newOIDCTrustPolicyGetCommand(),
		a.newOIDCTrustPolicyCreateCommand(),
		a.newOIDCTrustPolicyUpdateCommand(),
		a.newOIDCTrustPolicyDeleteCommand(),
	)
	return command
}

func (a *app) newOIDCProviderCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "provider",
		Short: "Manage OpenID Connect providers",
		Long:  "Manage and inspect OpenID Connect providers available to the current workspace. These providers are called workload identity providers in the API. Custom provider registration validates the issuer's OpenID configuration before saving. These commands require a workspace owner login.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	command.AddCommand(
		a.newOIDCProviderListCommand(),
		a.newOIDCProviderCreateCommand(),
		a.newOIDCProviderDeleteCommand(),
	)
	return command
}

func (a *app) newOIDCTrustPolicyListCommand() *cobra.Command {
	var format string
	command := &cobra.Command{
		Use:   "list",
		Short: "List OIDC trust policies in the current workspace",
		Long:  "List OpenID Connect trust policies in the current workspace. These policies are called workload identities in the API.\n\nThe default table includes a PERMISSIONS summary: unrestricted, deny all, a rule count such as 1 rule or 2 rules, or invalid for values that cannot be parsed. Run 'scope oidc trust-policy get <id>' to inspect full permissions. These commands require a workspace owner login.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateStructuredFormat(format); err != nil {
				return err
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			policies, err := runtime.control.ListWorkloadIdentities(cmd.Context(), state.AccessToken, state.WorkspaceID)
			if err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, policies)
			}
			t := output.NewTable("NAME", "ID", "ISSUER", "SUBJECT", "PERMISSIONS", "LAST EXCHANGED")
			inspectPermissions := false
			for _, policy := range policies {
				summary, inspect := permissionsSummary(policy.Permissions)
				inspectPermissions = inspectPermissions || inspect
				t.AppendRow(table.Row{
					policy.Name,
					policy.ID,
					policy.Issuer,
					policy.Subject,
					summary,
					optionalTime(policy.LastExchangedAt),
				})
			}
			if err := output.WriteTable(a.out, t); err != nil {
				return err
			}
			if inspectPermissions && a.isErrorTerminal() {
				_, err := fmt.Fprintln(a.errOut, "Run 'scope oidc trust-policy get <id>' to inspect full permissions, or use '--format json'.")
				return err
			}
			return nil
		},
	}
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}

func (a *app) newOIDCTrustPolicyGetCommand() *cobra.Command {
	var format string
	command := &cobra.Command{
		Use:   "get <id>",
		Short: "Show an OIDC trust policy and its permissions",
		Long:  "Show an OpenID Connect trust policy's metadata and full permissions by ID. These policies are called workload identities in the API. Run 'scope oidc trust-policy list' to find its ID.\n\nThe default table prints the policy metadata and its full permissions JSON, or unrestricted when no policy is set. Use '--format json' for the same single object printed by 'scope oidc trust-policy list --format json'. These commands require a workspace owner login.",
		Args:  exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateStructuredFormat(format); err != nil {
				return err
			}
			value := strings.TrimSpace(args[0])
			if value == "" {
				return usageError("OIDC trust policy ID must not be empty")
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			policies, err := runtime.control.ListWorkloadIdentities(cmd.Context(), state.AccessToken, state.WorkspaceID)
			if err != nil {
				return err
			}
			policy, err := resolveOIDCTrustPolicy(policies, value)
			if err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, policy)
			}
			return writeWorkloadIdentityPolicyTable(a.out, policy)
		},
	}
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}

func (a *app) newOIDCTrustPolicyCreateCommand() *cobra.Command {
	var issuer string
	var subject string
	var requiredClaimValues []string
	var permissionsValue string
	var format string
	command := &cobra.Command{
		Use:   "create <name>",
		Short: "Create an OIDC trust policy in the current workspace",
		Long:  "Create an OpenID Connect trust policy in the current workspace. These policies are called workload identities in the API. The policy's issuer must already be available as a built-in provider or a custom provider registered with 'scope oidc provider create'.\n\nUse --required-claim key=value (repeatable) to require token claims. Pass --permissions with a JSON access policy ({\"rules\": [...]}) to restrict the policy; omit it for unrestricted access. The default output prints the policy metadata, its full permissions, and the new policy ID for 'scope oidc trust-policy get <id>'. Use '--format json' to print the created policy as JSON. These commands require a workspace owner login.",
		Example: "  scope oidc trust-policy create ci --issuer https://token.actions.githubusercontent.com --subject repo:acme/app:environment:production --required-claim environment=production\n" +
			"  scope oidc trust-policy create reader --issuer https://token.actions.githubusercontent.com --subject repo:acme/app --permissions '{\"rules\":[{\"effect\":\"allow\",\"actions\":[\"data:read\"],\"resources\":[{\"type\":\"catalog\"}]}]}'\n" +
			"  scope oidc trust-policy create open --issuer https://token.actions.githubusercontent.com --subject repo:acme/app --format json",
		Args: exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateStructuredFormat(format); err != nil {
				return err
			}
			name := strings.TrimSpace(args[0])
			if name == "" {
				return usageError("OIDC trust policy name must not be empty")
			}
			if strings.TrimSpace(issuer) == "" {
				return usageError("--issuer is required")
			}
			if strings.TrimSpace(subject) == "" {
				return usageError("--subject is required")
			}
			requiredClaims, err := parseRequiredClaims(requiredClaimValues)
			if err != nil {
				return err
			}
			var permissions json.RawMessage
			if cmd.Flags().Changed("permissions") {
				if _, ok := parseAccessPolicyRules([]byte(permissionsValue)); !ok {
					return usageError(`--permissions must be a JSON object with a "rules" array`)
				}
				permissions = json.RawMessage(permissionsValue)
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			created, err := runtime.control.CreateWorkloadIdentity(cmd.Context(), state.AccessToken, state.WorkspaceID, controlplane.CreateWorkloadIdentityRequest{
				Name:           name,
				Issuer:         issuer,
				Subject:        subject,
				RequiredClaims: requiredClaims,
				Permissions:    permissions,
			})
			if err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, created)
			}
			if err := writeWorkloadIdentityPolicyTable(a.out, created); err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.errOut, "Created OIDC trust policy %s (%s).\n", created.Name, created.ID)
			return err
		},
	}
	command.Flags().StringVar(&issuer, "issuer", "", "OpenID Connect issuer URL matching an existing provider")
	command.Flags().StringVar(&subject, "subject", "", "required token subject")
	command.Flags().StringArrayVar(&requiredClaimValues, "required-claim", nil, "required token claim as key=value; may be repeated")
	command.Flags().StringVar(&permissionsValue, "permissions", "", `access policy as JSON ({"rules":[...]}); omit for an unrestricted policy`)
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}

func (a *app) newOIDCTrustPolicyUpdateCommand() *cobra.Command {
	var permissionsValue string
	var unrestricted bool
	var yes bool
	var format string
	command := &cobra.Command{
		Use:   "update <id>",
		Short: "Update an OIDC trust policy in place",
		Long:  "Update an OpenID Connect trust policy's permissions in place by ID without changing its policy ID. These policies are called workload identities in the API. Run 'scope oidc trust-policy list' to find its ID.\n\nPass --permissions with a JSON access policy ({\"rules\": [...]}) to replace the policy's rules, or --unrestricted to reset it to unrestricted access; one of the two is required. Permission changes apply to active exchanged credentials after the Proxy resolution cache expires, up to 3 minutes by default. Updating permissions discards the previous rules irreversibly.\n\nThe command prompts for confirmation before changing permissions. Pass --yes to skip the prompt, which is required when input is not interactive. On decline the command prints Cancelled. or, with '--format json', reports id, name, and updated as false.\n\nThe default output prints the updated policy's metadata and full permissions; use '--format json' to print the updated policy as JSON. These commands require a workspace owner login.",
		Example: "  scope oidc trust-policy update wip_123 --permissions '{\"rules\":[{\"effect\":\"allow\",\"actions\":[\"data:read\"],\"resources\":[{\"type\":\"catalog\"}]}]}'\n" +
			"  scope oidc trust-policy update wip_123 --unrestricted --yes",
		Args: exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateStructuredFormat(format); err != nil {
				return err
			}
			value := strings.TrimSpace(args[0])
			if value == "" {
				return usageError("OIDC trust policy ID must not be empty")
			}
			permissionsChanged := cmd.Flags().Changed("permissions")
			if permissionsChanged && unrestricted {
				return usageError("--permissions and --unrestricted cannot be used together")
			}
			if !permissionsChanged && !unrestricted {
				return usageError("specify --permissions or --unrestricted")
			}
			if permissionsChanged {
				if _, ok := parseAccessPolicyRules([]byte(permissionsValue)); !ok {
					return usageError(`--permissions must be a JSON object with a "rules" array`)
				}
			}
			if !yes && !a.isInputTerminal() {
				return usageError("--yes is required when input is not interactive")
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			policies, err := runtime.control.ListWorkloadIdentities(cmd.Context(), state.AccessToken, state.WorkspaceID)
			if err != nil {
				return err
			}
			policy, err := resolveOIDCTrustPolicy(policies, value)
			if err != nil {
				return err
			}
			if !yes {
				if _, err := fmt.Fprintln(a.errOut, "Current permissions:"); err != nil {
					return err
				}
				if err := writePermissions(a.errOut, policy.Permissions); err != nil {
					return err
				}
				question := fmt.Sprintf("Update OIDC trust policy %s (%s) with --permissions, replacing the existing rules? [y/N] ", policy.Name, policy.ID)
				if unrestricted {
					question = fmt.Sprintf("Update OIDC trust policy %s (%s) with --unrestricted, resetting permissions to unrestricted access? [y/N] ", policy.Name, policy.ID)
				}
				answer, err := a.readLine(cmd.Context(), question)
				if err != nil {
					return err
				}
				if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
					if format == structuredFormatJSON {
						return writeJSON(a.out, oidcTrustPolicyUpdateResult{ID: policy.ID, Name: policy.Name, Updated: false})
					}
					_, err := fmt.Fprintln(a.out, "Cancelled.")
					return err
				}
				refreshed, err := runtime.auth.LoadAccess(cmd.Context())
				if err != nil {
					return err
				}
				// Waiting for confirmation may expire the token; keep the confirmed target.
				state.AccessToken = refreshed.AccessToken
			}
			var updated controlplane.WorkloadIdentityPolicy
			if permissionsChanged {
				updated, err = runtime.control.SetWorkloadIdentityPermissions(cmd.Context(), state.AccessToken, state.WorkspaceID, policy.ID, json.RawMessage(permissionsValue))
			} else {
				updated, err = runtime.control.ClearWorkloadIdentityPermissions(cmd.Context(), state.AccessToken, state.WorkspaceID, policy.ID)
			}
			if err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, updated)
			}
			if err := writeWorkloadIdentityPolicyTable(a.out, updated); err != nil {
				return err
			}
			_, err = fmt.Fprintf(a.errOut, "Updated OIDC trust policy %s (%s).\n", updated.Name, updated.ID)
			return err
		},
	}
	command.Flags().StringVar(&permissionsValue, "permissions", "", `access policy as JSON ({"rules":[...]}); replaces the policy's rules`)
	command.Flags().BoolVar(&unrestricted, "unrestricted", false, "reset permissions to unrestricted access")
	command.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation")
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}

type oidcTrustPolicyUpdateResult struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Updated bool   `json:"updated"`
}

func (a *app) newOIDCTrustPolicyDeleteCommand() *cobra.Command {
	var yes bool
	var format string
	command := &cobra.Command{
		Use:   "delete <id>",
		Short: "Delete an OIDC trust policy by ID",
		Long:  "Delete an OpenID Connect trust policy by ID. These policies are called workload identities in the API. Run 'scope oidc trust-policy list' to find its ID. Deleting a policy is irreversible and also removes exchanged credentials tied to the policy.\n\nThe command prompts for confirmation before deleting. Pass --yes to skip the prompt, which is required when input is not interactive. Use '--format json' to print the result as JSON. These commands require a workspace owner login.",
		Args:  exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateTextFormat(format); err != nil {
				return err
			}
			value := strings.TrimSpace(args[0])
			if value == "" {
				return usageError("OIDC trust policy ID must not be empty")
			}
			if !yes && !a.isInputTerminal() {
				return usageError("--yes is required when input is not interactive")
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			policies, err := runtime.control.ListWorkloadIdentities(cmd.Context(), state.AccessToken, state.WorkspaceID)
			if err != nil {
				return err
			}
			policy, err := resolveOIDCTrustPolicy(policies, value)
			if err != nil {
				return err
			}
			if !yes {
				answer, err := a.readLine(cmd.Context(), fmt.Sprintf("Delete OIDC trust policy %s (%s)? [y/N] ", policy.Name, policy.ID))
				if err != nil {
					return err
				}
				if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
					if format == structuredFormatJSON {
						return writeJSON(a.out, oidcTrustPolicyDeleteResult{ID: policy.ID, Name: policy.Name, Deleted: false})
					}
					_, err := fmt.Fprintln(a.out, "Cancelled.")
					return err
				}
				refreshed, err := runtime.auth.LoadAccess(cmd.Context())
				if err != nil {
					return err
				}
				// Waiting for confirmation may expire the token; keep the confirmed target.
				state.AccessToken = refreshed.AccessToken
			}
			if err := runtime.control.DeleteWorkloadIdentity(cmd.Context(), state.AccessToken, state.WorkspaceID, policy.ID); err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, oidcTrustPolicyDeleteResult{ID: policy.ID, Name: policy.Name, Deleted: true})
			}
			_, err = fmt.Fprintf(a.out, "Deleted OIDC trust policy %s (%s).\n", policy.Name, policy.ID)
			return err
		},
	}
	command.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation")
	command.Flags().StringVar(&format, "format", structuredFormatText, "output format: text or json")
	return command
}

type oidcTrustPolicyDeleteResult struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
}

func resolveOIDCTrustPolicy(policies []controlplane.WorkloadIdentityPolicy, value string) (controlplane.WorkloadIdentityPolicy, error) {
	for _, candidate := range policies {
		if candidate.ID == value {
			return candidate, nil
		}
	}
	return controlplane.WorkloadIdentityPolicy{}, clierror.WithHint(
		clierror.New(clierror.ExitNotFound, fmt.Sprintf("OIDC trust policy ID %q was not found", value)),
		"run 'scope oidc trust-policy list' to find the policy ID",
	)
}

func parseRequiredClaims(values []string) (map[string]string, error) {
	claims := make(map[string]string, len(values))
	for _, raw := range values {
		key, value, ok := strings.Cut(raw, "=")
		if !ok || strings.TrimSpace(key) == "" {
			return nil, usageError("--required-claim must use key=value with a non-empty key")
		}
		if strings.TrimSpace(key) != key {
			return nil, usageError(fmt.Sprintf("--required-claim key %q must not have leading or trailing whitespace", key))
		}
		if _, exists := claims[key]; exists {
			return nil, usageError(fmt.Sprintf("--required-claim %q was specified more than once", key))
		}
		claims[key] = value
	}
	return claims, nil
}

func writeWorkloadIdentityPolicyTable(out io.Writer, policy controlplane.WorkloadIdentityPolicy) error {
	t := output.NewTable("FIELD", "VALUE")
	for _, row := range [][2]string{
		{"Name", emptyDash(policy.Name)},
		{"ID", emptyDash(policy.ID)},
		{"Issuer", emptyDash(policy.Issuer)},
		{"Audience", emptyDash(policy.Audience)},
		{"Subject", emptyDash(policy.Subject)},
		{"Required claims", formatRequiredClaims(policy.RequiredClaims)},
		{"Created by", emptyDash(policy.CreatedBy)},
		{"Created", policy.CreatedAt.UTC().Format(time.RFC3339)},
		{"Updated", policy.UpdatedAt.UTC().Format(time.RFC3339)},
		{"Last exchanged", optionalTime(policy.LastExchangedAt)},
	} {
		t.AppendRow(table.Row{row[0], row[1]})
	}
	if err := output.WriteTable(out, t); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, "Permissions:"); err != nil {
		return err
	}
	return writePermissions(out, policy.Permissions)
}

func formatRequiredClaims(claims map[string]string) string {
	if len(claims) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(claims))
	for key := range claims {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, key+"="+claims[key])
	}
	return strings.Join(parts, ",")
}

func (a *app) newOIDCProviderListCommand() *cobra.Command {
	var format string
	command := &cobra.Command{
		Use:   "list",
		Short: "List OIDC providers in the current workspace",
		Long:  "List OpenID Connect providers available to the current workspace. These providers are called workload identity providers in the API. These commands require a workspace owner login.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateStructuredFormat(format); err != nil {
				return err
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			providers, err := runtime.control.ListWorkloadIdentityProviders(cmd.Context(), state.AccessToken, state.WorkspaceID)
			if err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, providers)
			}
			return writeProviderTable(a.out, providers)
		},
	}
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}

func (a *app) newOIDCProviderCreateCommand() *cobra.Command {
	var issuer string
	var audiences []string
	var format string
	command := &cobra.Command{
		Use:     "create <name>",
		Short:   "Register a custom OIDC provider in the current workspace",
		Long:    "Register a custom OpenID Connect provider for the current workspace. These providers are called workload identity providers in the API. ScopeDB fetches and validates the issuer's OpenID configuration before saving the provider, so the issuer must serve a matching discovery document.\n\nPass --audience one or more times to accept tokens with those audiences; omit it to use the control-plane OAuth issuer as the default audience. Use '--format json' to print the created provider as JSON. These commands require a workspace owner login.",
		Example: "  scope oidc provider create raft --issuer https://api.raft.build/oidc/acme-team --audience scopedb",
		Args:    exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateStructuredFormat(format); err != nil {
				return err
			}
			name := strings.TrimSpace(args[0])
			if name == "" {
				return usageError("OIDC provider name must not be empty")
			}
			if strings.TrimSpace(issuer) == "" {
				return usageError("--issuer is required")
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			created, err := runtime.control.CreateWorkloadIdentityProvider(cmd.Context(), state.AccessToken, state.WorkspaceID, controlplane.CreateWorkloadIdentityProviderRequest{
				Name:      name,
				Issuer:    issuer,
				Audiences: audiences,
			})
			if err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, created)
			}
			return writeProviderTable(a.out, []controlplane.WorkloadIdentityProvider{created})
		},
	}
	command.Flags().StringVar(&issuer, "issuer", "", "OpenID Connect issuer URL")
	command.Flags().StringArrayVar(&audiences, "audience", nil, "accepted token audience; may be repeated")
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}

func (a *app) newOIDCProviderDeleteCommand() *cobra.Command {
	var yes bool
	var format string
	command := &cobra.Command{
		Use:   "delete <issuer>",
		Short: "Delete a custom OIDC provider by issuer",
		Long:  "Delete a custom OpenID Connect provider by its issuer URL. These providers are called workload identity providers in the API. Run 'scope oidc provider list' to find custom provider issuers. Built-in providers cannot be deleted. Deleting a custom provider is irreversible and also removes trust policies that use its issuer, along with their exchanged credentials.\n\nBefore deleting, the command prints a warning that lists the trust policies which will also be deleted, then prompts for confirmation. Pass --yes to skip the prompt, which is required when input is not interactive. Use '--format json' to print the result as JSON. These commands require a workspace owner login.",
		Args:  exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateTextFormat(format); err != nil {
				return err
			}
			value := strings.TrimSpace(args[0])
			if value == "" {
				return usageError("OIDC provider issuer must not be empty")
			}
			if !yes && !a.isInputTerminal() {
				return usageError("--yes is required when input is not interactive")
			}
			runtime, err := a.runtime(cmd)
			if err != nil {
				return err
			}
			state, err := runtime.auth.LoadWorkspaceAccess(cmd.Context())
			if err != nil {
				return err
			}
			providers, err := runtime.control.ListWorkloadIdentityProviders(cmd.Context(), state.AccessToken, state.WorkspaceID)
			if err != nil {
				return err
			}
			var provider controlplane.WorkloadIdentityProvider
			found := false
			for _, candidate := range providers {
				if candidate.Issuer == value {
					provider = candidate
					found = true
					break
				}
			}
			if !found {
				return clierror.WithHint(
					clierror.New(clierror.ExitNotFound, fmt.Sprintf("OIDC provider issuer %q was not found", value)),
					"run 'scope oidc provider list' to find custom provider issuers",
				)
			}
			if !provider.Custom {
				return clierror.WithHint(
					clierror.New(clierror.ExitUsage, fmt.Sprintf("OIDC provider %q is built in and cannot be deleted", value)),
					"run 'scope oidc provider list' to see custom providers",
				)
			}
			policies, err := runtime.control.ListWorkloadIdentities(cmd.Context(), state.AccessToken, state.WorkspaceID)
			if err != nil {
				return err
			}
			var affected []controlplane.WorkloadIdentityPolicy
			for _, policy := range policies {
				if policy.Issuer == provider.Issuer {
					affected = append(affected, policy)
				}
			}
			sort.Slice(affected, func(i, j int) bool {
				if affected[i].Name != affected[j].Name {
					return affected[i].Name < affected[j].Name
				}
				return affected[i].ID < affected[j].ID
			})
			if len(affected) == 0 {
				if _, err := fmt.Fprintf(a.errOut, "Warning: deleting OIDC provider %s (%s) also deletes any trust policies that use its issuer, along with their exchanged credentials.\n", provider.Name, provider.Issuer); err != nil {
					return err
				}
			} else {
				noun := "trust policies"
				if len(affected) == 1 {
					noun = "trust policy"
				}
				if _, err := fmt.Fprintf(a.errOut, "Warning: deleting OIDC provider %s (%s) also deletes %d %s using its issuer, along with their exchanged credentials:\n", provider.Name, provider.Issuer, len(affected), noun); err != nil {
					return err
				}
				for _, policy := range affected {
					if _, err := fmt.Fprintf(a.errOut, "  - %s (%s)\n", policy.Name, policy.ID); err != nil {
						return err
					}
				}
			}
			if !yes {
				answer, err := a.readLine(cmd.Context(), fmt.Sprintf("Delete OIDC provider %s (%s)? [y/N] ", provider.Name, provider.Issuer))
				if err != nil {
					return err
				}
				if !strings.EqualFold(answer, "y") && !strings.EqualFold(answer, "yes") {
					if format == structuredFormatJSON {
						return writeJSON(a.out, oidcProviderDeleteResult{Issuer: provider.Issuer, Name: provider.Name, Deleted: false})
					}
					_, err := fmt.Fprintln(a.out, "Cancelled.")
					return err
				}
				refreshed, err := runtime.auth.LoadAccess(cmd.Context())
				if err != nil {
					return err
				}
				// Waiting for confirmation may expire the token; keep the confirmed target.
				state.AccessToken = refreshed.AccessToken
			}
			if err := runtime.control.DeleteWorkloadIdentityProvider(cmd.Context(), state.AccessToken, state.WorkspaceID, controlplane.DeleteWorkloadIdentityProviderRequest{Issuer: provider.Issuer}); err != nil {
				return err
			}
			if format == structuredFormatJSON {
				return writeJSON(a.out, oidcProviderDeleteResult{Issuer: provider.Issuer, Name: provider.Name, Deleted: true})
			}
			_, err = fmt.Fprintf(a.out, "Deleted OIDC provider %s (%s).\n", provider.Name, provider.Issuer)
			return err
		},
	}
	command.Flags().BoolVarP(&yes, "yes", "y", false, "skip confirmation")
	command.Flags().StringVar(&format, "format", structuredFormatText, "output format: text or json")
	return command
}

type oidcProviderDeleteResult struct {
	Issuer  string `json:"issuer"`
	Name    string `json:"name"`
	Deleted bool   `json:"deleted"`
}

func writeProviderTable(out io.Writer, providers []controlplane.WorkloadIdentityProvider) error {
	t := output.NewTable("NAME", "ISSUER", "AUDIENCES", "TYPE")
	for _, provider := range providers {
		providerType := "built-in"
		if provider.Custom {
			providerType = "custom"
		}
		t.AppendRow(table.Row{
			provider.Name,
			provider.Issuer,
			joinList(provider.Audiences),
			providerType,
		})
	}
	return output.WriteTable(out, t)
}
