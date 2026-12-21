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
	"fmt"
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
		Long:  "Inspect OpenID Connect trust policies and providers for the current workspace. These commands require a workspace owner login.",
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
		Short: "Inspect OpenID Connect trust policies",
		Long:  "Inspect OpenID Connect trust policies in the current workspace. These policies are called workload identities in the API. These commands require a workspace owner login.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	command.AddCommand(a.newOIDCTrustPolicyListCommand(), a.newOIDCTrustPolicyGetCommand())
	return command
}

func (a *app) newOIDCProviderCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "provider",
		Short: "Inspect OpenID Connect providers",
		Long:  "Inspect OpenID Connect providers available to the current workspace. These providers are called workload identity providers in the API. These commands require a workspace owner login.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	command.AddCommand(a.newOIDCProviderListCommand())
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
		Use:   "get <id-or-name>",
		Short: "Show an OIDC trust policy and its permissions",
		Long:  "Show an OpenID Connect trust policy's metadata and full permissions by ID or unique name. These policies are called workload identities in the API.\n\nThe default table prints the policy metadata and its full permissions JSON, or unrestricted when no policy is set. Use '--format json' for the same single object printed by 'scope oidc trust-policy list --format json'. These commands require a workspace owner login.",
		Args:  exactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateStructuredFormat(format); err != nil {
				return err
			}
			value := strings.TrimSpace(args[0])
			if value == "" {
				return usageError("OIDC trust policy ID or name must not be empty")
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
			if err := output.WriteTable(a.out, t); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(a.out); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(a.out, "Permissions:"); err != nil {
				return err
			}
			return writePermissions(a.out, policy.Permissions)
		},
	}
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}

func resolveOIDCTrustPolicy(policies []controlplane.WorkloadIdentityPolicy, value string) (controlplane.WorkloadIdentityPolicy, error) {
	for _, policy := range policies {
		if policy.ID == value {
			return policy, nil
		}
	}
	var matches []controlplane.WorkloadIdentityPolicy
	for _, policy := range policies {
		if policy.Name == value {
			matches = append(matches, policy)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return controlplane.WorkloadIdentityPolicy{}, clierror.WithHint(
			clierror.New(clierror.ExitNotFound, "OIDC trust policy was not found"),
			"use an ID from 'scope oidc trust-policy list'",
		)
	default:
		return controlplane.WorkloadIdentityPolicy{}, usageError("OIDC trust policy name is ambiguous; use its ID from 'scope oidc trust-policy list'")
	}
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
			return output.WriteTable(a.out, t)
		},
	}
	command.Flags().StringVar(&format, "format", structuredFormatTable, "output format: table or json")
	return command
}
