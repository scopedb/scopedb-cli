# Connect the CLI and your application

This guide follows the selected repository revision; `main` can include unreleased changes. For an installed release, browse the guide at its matching [release tag](https://github.com/scopedb/scopedb-cli/tags). Run `scope version` to identify your version and `scope --help` to check its commands. See the [changelog](../CHANGELOG.md) for migration steps when upgrading.

Use `scope auth login` for the CLI. Use a workspace endpoint and API key for application SDKs. The CLI stores its login in your OS keyring when available, with a local file fallback; SDKs do not read it.

## Verify your login

```sh
scope auth login
scope auth status
scope doctor
scope query 'SELECT 1 AS ready'
```

`scope auth login` prints an approval URL, opens your browser, and completes sign-in through a local callback once approved in the ScopeDB Console (pass `--no-browser` to open the printed URL yourself). Running `scope auth login` again lets you re-authenticate or switch accounts.

For SSH, containers, or approval from another device, use device authorization:

```sh
scope auth login --use-device-code --no-browser
```

Open the printed verification link in any browser to approve the request (omit `--no-browser` to also launch a local browser).

Login keeps your selected workspace or picks an available one automatically; pass `--workspace <id>` during login or run `scope workspace list` and `scope workspace use <id>` to switch (both owned and shared workspaces require IDs, not display names). If your account still needs approval or has no workspace yet, open the Console with `scope console --open` and run `scope workspace use <id>` once one is ready.

`scope auth status` checks your login against ScopeDB and shows the credential source (`keyring` or `plaintext`, including the file path), expiration, and target workspace. `scope workspace get` inspects workspace details and provisioning status, and `scope doctor` runs connectivity plus a read-only data-plane query check (use `scope query 'SELECT 1 AS ready'` as a readiness gate in scripts, since `doctor` reports incomplete account setup as a warning).

## Use headless Linux

On Linux, the OS keyring requires D-Bus and a Secret Service provider such as GNOME Keyring. On servers, SSH sessions, and containers without one, `scope auth login` warns on stderr and saves credentials unencrypted in `credentials.json` (`0600` on Unix, under `$XDG_CONFIG_HOME/scopedb` or `~/.config/scopedb` unless `SCOPEDB_HOME` is set):

```sh
scope auth login --use-device-code --no-browser
scope auth status
scope query 'SELECT 1 AS ready'
```

Pass `--insecure-storage` to write `credentials.json` directly without trying the keyring for that login. Subsequent commands and token refreshes stay on whichever store holds the active login; to return to the keyring after restoring access, re-authenticate with `scope auth login` without `--insecure-storage`.

## Get application credentials

Show the selected workspace's endpoint and create a key for your application:

```sh
scope workspace get
scope api-key create my-app --expires-in 720h
```

Keys created without `--expires-in` or `--expires-at` get a default expiration. Pass `--expires-in` with a duration such as `720h`, or `--expires-at` with an RFC3339 timestamp, to choose the expiration. The command reports the expiration on stderr; create a replacement key and update your application before the old key expires.

Pass `--permissions` with a JSON access policy (`{"rules": [...]}`) to restrict what the key can do; omit it for full workspace access. Each rule has an `effect` (`allow` or `deny`), one or more `actions` (`data:read`, `data:write`, `data:delete`, `catalog:read`, `catalog:write`, or `catalog:delete`), and one or more `resources` (`catalog`, `database` with `name`, `schema` with `database` and `name`, or `table` with `database`, `schema`, and `name`). An empty `rules` array (`{"rules":[]}`) denies every action. The CLI forwards the policy verbatim and leaves rule validation to the server. Permissions are fixed at creation and cannot change later, so decide them before creating the key. For example, a restricted key that can read all tables in a database except one sensitive table, along with its catalog metadata:

```sh
scope api-key create reader --permissions '{
  "rules": [
    {"effect":"allow","actions":["data:read","catalog:read"],"resources":[{"type":"database","name":"scopedb"}]},
    {"effect":"deny","actions":["data:read"],"resources":[{"type":"table","database":"scopedb","schema":"public","name":"secrets"}]}
  ]
}'
```

The key is shown only once on stdout. Store it in your application's secret manager. The command requires a CLI login; an existing API key cannot manage keys through the CLI. The workspace owner sees every key in the workspace, while a member sees and manages only keys they created. `scope api-key list` shows each key's creator to help distinguish keys with the same name. Use separate keys for development, staging, and production.

`scope api-key list` shows a `PERMISSIONS` summary in its default table: `unrestricted` when no policy is set, `deny all` for an empty `rules` array, a rule count such as `1 rule` or `2 rules`, or `invalid` for a value that cannot be parsed. When any listed key is restricted or has an invalid value, an interactive terminal also prints a one-line hint to stderr pointing to `scope api-key get <id>` and `--format json`; `--format json` includes each key's full `permissions` field. `scope api-key get <id-or-name>` shows one key's metadata and full permissions JSON, ready to copy into `scope api-key create --permissions`, or `unrestricted` when no policy is set; `--format json` prints the same single object as one entry of `scope api-key list --format json`, without the secret. Like `scope api-key revoke`, it resolves an exact ID first and otherwise a unique name.

Revoke a key with `scope api-key revoke <id>`, using the ID from `scope api-key list`. A unique name also works, but repeated names require an ID; if an ID also matches another key's name, the ID wins. The confirmation shows the selected name and ID, and declining it sends no deletion.

Copy the workspace's data-plane endpoint, without appending `/v1/statements`. The key only grants access to the workspace it was created in. The CLI does not read API keys: `scope query`, `scope catalog`, and `scope doctor` always use your login and the workspace selected with `scope workspace use`. The CLI ignores `SCOPEDB_ENDPOINT` and `SCOPEDB_API_KEY`, so you can keep them set for SDK applications, but they do not choose the CLI's workspace. Run `scope auth status` to confirm the target before changing the catalog.

Do not copy CLI login credentials to another host: the refresh token rotates on every use, and reusing an old one revokes the login. For unattended jobs, see [Run in CI without a login](#run-in-ci-without-a-login); other automation connects through an SDK with an API key.

To end your login session, run `scope auth logout`. Logout does not revoke application API keys.

## Run in CI without a login

In GitHub Actions, [`scopedb/scopedb-actions`](https://github.com/scopedb/scopedb-actions) installs the `scope` CLI and signs data commands in with the job's OIDC token, without `scope auth login` and without a stored credential:

```yaml
permissions:
  contents: read
  id-token: write
jobs:
  apply:
    runs-on: ubuntu-24.04
    environment: production
    steps:
      - uses: actions/checkout@v7
      - uses: scopedb/scopedb-actions@v1
        with:
          workspace-id: "0123456789ab"
      - run: scope catalog plan --file catalog.yaml --format json > plan.json
      - run: scope catalog apply --plan plan.json
```

Pass `version` to pin an exact release or semver range (for example `'0.3.0'` or `'0.3.x'`), or omit it to install the latest release. The action installs `scope` and exports `SCOPEDB_WORKSPACE_ID` and `SCOPEDB_OIDC_TOKEN` for subsequent steps.

Each `scope` invocation exchanges the token for a short-lived workspace credential. The CLI persists neither the token nor the exchanged credential; the action hands the token to later steps through the runner's `$GITHUB_ENV` file, masked in logs. A valid stored login takes precedence when one exists; a stored login the control plane has expired does not block the exchange. Management commands such as `scope workspace` and `scope api-key` still require a login. A workspace owner must first create an OpenID Connect trust policy in the Console matching the token's `sub` claim; on GitHub Actions the job's `environment` shapes that claim, so environment protection rules can gate the token before it is issued.

Outside GitHub Actions, arrange for `SCOPEDB_WORKSPACE_ID` and `SCOPEDB_OIDC_TOKEN` to be set in the job environment, with the token requested for the control-plane origin as its audience.

## Manage OIDC trust policies

Workspace owners can create, update, inspect, and delete the workspace's OpenID Connect trust policies and providers with `scope oidc provider create`, `scope oidc provider list`, `scope oidc provider delete`, `scope oidc trust-policy create`, `scope oidc trust-policy update <id>`, `scope oidc trust-policy list`, `scope oidc trust-policy get <id>`, and `scope oidc trust-policy delete <id>`. These commands require a workspace owner login; other workspace members receive an authorization error. The API calls these resources workload identities and workload identity providers.

Create a provider before a trust policy that uses its issuer. Built-in providers such as GitHub Actions are always available; to trust another issuer, register a custom provider first:

```sh
scope oidc provider create raft --issuer https://api.raft.build/oidc/acme-team --audience scopedb
scope oidc provider list
```

The provider name, issuer URL, and optional repeatable `--audience` values describe the tokens the provider accepts; omit `--audience` to default to the control-plane OAuth issuer. Registration fetches the issuer's OpenID configuration (`/.well-known/openid-configuration`) server-side and rejects issuers that do not serve a matching discovery document with usable signing keys. The default table prints the created provider like a `scope oidc provider list` row; `--format json` prints the created provider as JSON.

Then create a trust policy for that provider's exact issuer:

```sh
scope oidc trust-policy create ci --issuer https://token.actions.githubusercontent.com --subject repo:acme/app:environment:production --required-claim environment=production
scope oidc trust-policy list
```

The issuer must match a built-in provider or a custom provider already registered in the workspace. Repeat `--required-claim key=value` to require token claims (keys must be unique and non-empty; the `aud` claim is configured on the provider). Pass `--permissions` with a JSON access policy (`{"rules": [...]}`) using the same format described under [Get application credentials](#get-application-credentials); omit it for unrestricted access and use `{"rules":[]}` to deny every action. The CLI forwards the policy verbatim and leaves rule validation to the server. The default output prints the created policy's metadata, full permissions, and its ID for `scope oidc trust-policy get <id>`; `--format json` prints the same single object as one entry of `scope oidc trust-policy list --format json`.

`scope oidc trust-policy list` shows each policy's name, ID, issuer, subject, permissions summary, and last exchange time. The `PERMISSIONS` summary uses the same values as `scope api-key list`: `unrestricted` when no policy is set, `deny all` for an empty `rules` array, a rule count such as `1 rule` or `2 rules`, or `invalid` for a value that cannot be parsed. When any listed policy is restricted or has an invalid value, an interactive terminal also prints a one-line hint to stderr pointing to `scope oidc trust-policy get <id>` and `--format json`.

`scope oidc trust-policy get <id>` shows one policy's metadata and full permissions JSON, or `unrestricted` when no policy is set; legacy or invalid policy values are printed as stored. It requires an ID from `scope oidc trust-policy list`; names are not accepted. `--format json` prints the same single object as one entry of `scope oidc trust-policy list --format json`.

`scope oidc trust-policy update <id>` updates a trust policy's permissions in place by ID without changing its policy ID; names are not accepted. Identity-matching fields (`issuer`, `subject`, and `required_claims`) cannot be changed after creation. Pass `--permissions` with a JSON access policy in the same format as `scope oidc trust-policy create` to replace the rules, or `--unrestricted` to reset the policy to unrestricted access; one of the two is required, and conflicting flags are rejected locally. Replacing or clearing permissions discards the previous rules irreversibly, so the command resolves the policy first, prints its current permissions to stderr, and states the effect with its name and ID in a confirmation prompt that defaults to no. Pass `-y` or `--yes` to skip the prompt, which is required when input is not interactive. Permission changes apply to active exchanged credentials after the Proxy resolution cache expires (3 minutes by default). On success the default output prints the updated policy metadata and full permissions; on decline it prints `Cancelled.`; `--format json` prints the updated policy as the same single object as one entry of `scope oidc trust-policy list --format json`, or reports `id`, `name`, and `updated` as `false` when declined.

`scope oidc provider list` shows each provider's name, issuer, audiences, and whether it is `built-in` or `custom`. `--format json` prints the policy or provider objects as JSON for trust policy and provider creations and listings and for a single trust policy.

`scope oidc trust-policy delete <id>` deletes a trust policy by ID; names are not accepted. It resolves the policy first and shows its name and ID in a confirmation prompt that defaults to no. Pass `-y` or `--yes` to skip the prompt, which is required when input is not interactive. Deletion is irreversible and also removes exchanged credentials tied to the policy. On success the command prints a confirmation, or `Cancelled.` when declined; `--format json` reports `id`, `name`, and `deleted` as `true` or `false`. If the ID is not found, run `scope oidc trust-policy list` to find the current policy ID.

`scope oidc provider delete <issuer>` deletes a custom provider by its issuer URL; built-in providers cannot be deleted. It resolves the provider first, prints a warning listing the trust policies that use its issuer (and will also be deleted), and shows its name and issuer in the confirmation prompt, with the same `-y`/`--yes` and interactive requirements as `scope oidc trust-policy delete`. Deleting a custom provider is irreversible and also removes trust policies that use its issuer, along with their exchanged credentials. The warning is printed even with `--yes`. `--format json` reports `issuer`, `name`, and `deleted` as `true` or `false`; run `scope oidc provider list` to see current custom providers and their issuers.

## Connect an SDK

Pass the endpoint and key explicitly to your SDK client; the CLI does not configure SDKs or export its short-lived login credentials.

| Client                | Setup and runnable examples                                                                 |
| --------------------- | ------------------------------------------------------------------------------------------- |
| JavaScript/TypeScript | [scopedb](https://github.com/scopedb/scopedb-js#readme)                                     |
| Go                    | [goscopedb](https://github.com/scopedb/goscopedb#readme)                                    |
| Rust                  | [scopedb-client](https://github.com/scopedb/scopedb-client/tree/main/scopedb-client#readme) |

Start with `SELECT 1 AS ready` before querying application tables. Keep keys in trusted server-side code and use the SDK's documented write examples after your read-only connection test succeeds.

## Diagnose a failed connection

```sh
scope doctor --format json --timeout 15s
```

Each remote check has its own timeout, defaulting to five seconds. Resolving login credentials and running the test query share one check's timeout. `--timeout 0` disables this per-check limit; individual control-plane HTTP requests retain their 15-second limit. Ctrl+C can interrupt checks. Cancellation may take an additional five seconds while the CLI attempts to cancel an already-submitted query.

If a timed-out query reports that server cancellation could not be confirmed, retain the statement ID and check its outcome before retrying. The statement may have completed or still be running; repeating a write could duplicate its effects. A successful cancellation request only confirms cancellation when the returned statement status is `cancelled`.

| Symptom                         | Next step                                                                                              |
| ------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Not logged in                   | Run `scope auth login`.                                                                                |
| OS keyring unavailable          | See [headless Linux setup](#use-headless-linux) for device authorization and explicit plaintext login. |
| No workspace selected           | Run `scope workspace list`, then `scope workspace use <id>`.                                           |
| Workspace is still provisioning | Check `scope workspace get` or the Console and retry when the workspace is ready.                      |
| Operation timed out             | Check connectivity; increase `doctor --timeout` only if the per-check limit is too short.              |

JSON diagnostics keep the same `ok` and `checks` fields as table diagnostics. Failed checks exit with code 1; invalid flags exit with code 2; Ctrl+C exits with code 130. Include a reported request ID when asking for support, and omit API keys and session credentials.
