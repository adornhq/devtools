# Adorn developer tools

Manage an Adorn platform and its marketplaces from a terminal or an automation job. The `adorn` executable and the shared Rust client use the [platform API contract](openapi/platform.json). App credentials and partner endpoints belong to a separate API.

[Platform API quickstart](https://docs.adornhq.com/platform-api) · [API reference](https://docs.adornhq.com/api)

## Install

Use the installer for macOS (Apple Silicon or Intel), Linux with glibc (ARM64 or x64), or Windows x64. It checks the archive's SHA-256 digest before installing in your user directory.

**macOS and Linux**

```sh
curl -fsSL https://get.adornhq.com/install.sh | sh
```

**Windows PowerShell**

```powershell
irm https://get.adornhq.com/install.ps1 | iex
```

Open a new terminal and run `adorn --version` to verify the installation.

To pin a version, include its release tag in the URL. For example, use `https://get.adornhq.com/v0.1.0/install.sh` or `https://get.adornhq.com/v0.1.0/install.ps1`. For manual installation, download the archive and its `.sha256` file from [Releases](https://github.com/adornhq/devtools/releases) and verify the checksum before extracting. Managed devices may restrict unsigned downloads.

### Update

Run `adorn update --check` to see whether a newer stable version is available. Run `adorn update` to install it. If you have version 0.1.0, rerun the installer above once to get the update command.

Updates are manual and require no login. The CLI verifies the download’s SHA-256 digest and the new executable’s version before replacing the running copy. It leaves your settings and platform approvals in place. To roll back, use a pinned installer URL.

Add `--json` to either command for automation. The result includes `currentVersion` (before the command), `latestVersion` and a `status` of `up_to_date`, `update_available` or `updated`. All three statuses exit successfully.

## Connect a platform

```sh
adorn auth login
adorn whoami
adorn marketplaces list
```

Sign in on the same computer. Compare the code in the terminal with the one in your browser and cancel if they differ. Choose one platform you administer. If the browser does not open, use the URL printed by the CLI. `adorn auth login --no-browser` always prints the URL and waits for the local callback.

**Approval grants full administrator access**, including permission to issue API keys. Access ends with your browser session, within eight hours. Signing out of Adorn, losing administrator access or resetting your password ends the grant. API keys created during that session remain independent and need their own revocation.

Repeat login to approve another platform. The most recent approval becomes active. Use the UID to distinguish platforms with the same name. A sandbox platform can have marketplaces with their own production and sandbox environments.

```sh
adorn switch                            # List saved approvals and expiration times
adorn switch p_0123456789ABCDEFGHIJKL    # Change the active platform
adorn whoami --platform p_0123456789ABCDEFGHIJKL
adorn auth logout                       # Revoke only the selected approval
```

Use `--platform UID` to target one command without changing your selection. An expired or missing approval never selects another platform. `expiresAt` is a Unix timestamp in seconds. The CLI uses the OS credential store. If unavailable during login, it warns and stores the token in a private plaintext file. `ADORN_CONFIG_DIR` overrides the user configuration directory. `ADORN_CREDENTIAL_STORE=file` explicitly selects the file backend for new approvals.

### Trusted automation

Inject one credential from a secret manager. Use `ADORN_API_KEY` for a platform API key or `ADORN_ACCESS_TOKEN` for an existing short-lived bearer token. You can also pipe an API key to `adorn whoami --api-key-stdin`. The CLI uses the explicit credential for that invocation without saving it. With `--platform UID`, it verifies the target before sending the operation. Unset the credential before managing browser approvals.

## Upgrade scripts to 0.2

Use the app UID alone for `apps list-subscribers`, `apps set-suspension`, and `catalog replace-app-categories`. Remove `--marketplace-uid` from those three commands. For example, `adorn apps list-subscribers --app-uid "$APP_UID"` reads subscribers across that app’s plans.

To prepare a directory, use `adorn publishers list --marketplace-uid "$MARKETPLACE_UID"` to check publisher identities before creating an external listing. Use `adorn appearance get --marketplace-uid "$MARKETPLACE_UID"` to check the branding on the catalog homepage. The [app guide](https://docs.adornhq.com/api-apps) covers publication and category placement.

## Set marketplace billing

Read the marketplace’s billing policy before changing it. Free apps and direct publisher billing are available by default. For example, if the read returns version 0, preview allowing both publisher and Adorn subscriptions.

```sh
adorn payments get-policy --marketplace-uid "$MARKETPLACE_UID"
adorn payments update-policy --marketplace-uid "$MARKETPLACE_UID" --policy both --version 0 --dry-run
```

Choose `publisher`, `adorn` or `both`. Supply the current version and remove `--dry-run` to save. Existing customer agreements continue. Review the platform’s commission, terms and payout readiness with `adorn payments get`. The platform billing portal command has been retired.

## Work with the API

```sh
adorn search 'signing key'
adorn commands --json
adorn schema marketplaces create
adorn marketplaces create --help
adorn completions zsh
```

These commands and `--dry-run` work offline. The schema contains the command, its OpenAPI operation and the components it references. Dry runs validate the request and show the method, path template and supplied field names with values removed. The server checks current permissions and business rules when you execute the request.

```sh
creation_id="$(uuidgen)"
adorn marketplaces create --name Acme --idempotency-key "$creation_id" --dry-run
adorn marketplaces create --name Acme --idempotency-key "$creation_id"
adorn marketplaces get m_0123456789ABCDEFGHIJKL
adorn marketplaces archive m_0123456789ABCDEFGHIJKL --dry-run
adorn team list-members --all --max-pages 10
```

Commands run without an additional confirmation. For an uncertain creation outcome, reuse the same idempotency key and body. Check current state before retrying other writes. The client does not follow redirects or automatically retry requests.

Use typed flags or supply the entire JSON body as a literal, `@file` or `-` for stdin. For explicit nulls, nested structures or alternative command shapes, use a complete body. The body and an API key cannot share stdin.

```sh
adorn workflows validate --marketplace-uid m_0123456789ABCDEFGHIJKL --body @workflow.json
adorn marketplaces update m_0123456789ABCDEFGHIJKL --metadata '{"pilot":false}'
adorn api-keys create --output-file ./admin-key.json
```

Responses go to stdout as JSON. A successful 204 writes nothing. `--all` writes one JSON document per page, preserving page-level totals, filters and cursors. Earlier pages may have been written if a later request fails. Errors go to stderr as JSON with a nonzero exit code. API errors preserve the request ID, action, issues and retry delay in seconds when supplied.

Key material, portal links, images and fonts require a pipe, redirection or `--output-file`. Use a new, private destination. The CLI refuses to overwrite files. Avoid printing or committing secrets.

### Choose marketplace fonts

Use `defaultFont` for text and controls and `displayFont` for prominent headlines. The `managedFonts` list in [appearance settings](https://docs.adornhq.com/api-marketplaces#set-the-appearance) gives each family’s ID, name and download URL. Managed selections follow Adorn’s font updates.

```sh
adorn appearance get --marketplace-uid "$MARKETPLACE_UID" | jq '.managedFonts[] | {id, name}'
adorn appearance update --marketplace-uid "$MARKETPLACE_UID" \
  --default-font '{"managedId":"inter"}' --display-font '{"managedId":"manrope"}' --dry-run
```

Remove `--dry-run` to save. Omit either field to keep its value. Use `--display-font null` to inherit the default font or `--default-font null` to use the system font for text and controls.

For a custom upload, put an object such as `{"displayFont":{"woff2":"data:font/woff2;base64,…"}}` in `branding.json`, replacing `…` with the encoded file. Each file must be upright and at most 512 KiB before encoding. Variable fonts must span weights 400 through 700. Display fonts can also use one static weight.

To download a font, set `FONT_FILENAME` to the last segment of its `woff2Url` from `defaultFont`, `displayFont` or `managedFonts`.

```sh
adorn appearance update --marketplace-uid "$MARKETPLACE_UID" --body @branding.json
adorn appearance get-font --marketplace-uid "$MARKETPLACE_UID" "$FONT_FILENAME" --output-file ./marketplace.woff2
```

## Develop and verify

### Build from source

Use stable Rust with Cargo from a local checkout. The generated Rust source and OpenAPI document are included, so building the CLI requires no Node.js setup.

```sh
cargo build --locked
export PATH="$PWD/target/debug:$PATH"
adorn --help
adorn commands
```

### Verify the client

The API crate owns operation descriptors, input validation and transport. The CLI owns command presentation, browser login and local credentials. The generator reads Cloudflare Forge's operation model and the original schemas to retain exact request constraints and response formats.

Use the checked-in contract to verify the client. The snapshot includes agent permission metadata for each command. This metadata describes client capabilities and does not grant access.

```sh
npm ci
npm run check
npm test
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

To import an updated platform contract, run `npm run sync -- /path/to/public-openapi.json`. To regenerate the Rust descriptors after editing the local contract, run `npm run generate`. Review changes to the contract and generated code together. Tests use isolated credentials and local HTTP servers.
