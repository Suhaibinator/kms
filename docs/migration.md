# Migrating gradethis from SuhaibParameterStore

This service exists to replace SuhaibParameterStore. The migration is done
when gradethis builds and runs with no dependency on
`SuhaibParameterStoreClient`.

> **`0.3.x` cutover:** initialize a fresh KMS database. There is no supported
> in-place upgrade from a `0.2.x` SQLite database and no compatibility path for
> its client-bound tokens or release digests.

> **Schema-track cutover:** baselines before the independent schema-track
> baseline (3) still require a fresh database. Process-scoped release pinning
> introduces baseline 4 and supports a transactional, data-preserving upgrade
> from exact baseline 3. Other physical schemas and stamps are rejected without
> mutation.

## Upgrade to baseline 6 for external mTLS

Before opening an existing database with the new binary, stop KMS and take a
[verified backup](operations.md#backups) using the previous binary. Keep the
matching master key separately, along with the previous binary and
configuration. Verify that the backup can be restored in isolation.

The server upgrades exact baselines 3, 4 (including the variant missing the
disconnect index) and 5 to baseline 6 in one transaction. This happens even
when external mTLS is off. Existing identities start with external access
disabled. Store the external trust file and CA bundles in your deployment
configuration. They are separate from the SQLite backup.

To roll back just the feature, [disable external trust](external-mtls.md#rollback)
and keep the current binary and database. Older binaries cannot open baseline
6. For a binary downgrade, stop KMS, preserve the upgraded database and restore
the pre-upgrade backup with the previous binary, configuration and matching
key. Account for any writes since the backup, including revocations, before
reopening access.

## Upgrade baseline 3 for instance pinning

Stop KMS and take a backup with the previous binary. Start the updated server
against that database: it verifies the full baseline, adds the session and
assignment-delivery tables, and updates the baseline stamp in one transaction.
Existing releases, digests, resources, identities, policies, and audit history
remain unchanged. Failure rolls back the schema and stamp together. Normal
existing-database inspection still uses a private copy of the database and WAL.

Deploy updated SDKs after the server. Older SDKs continue following active
tracks but cannot be pinned. To roll back the server, stop it and restore the
pre-upgrade backup with the previous binary; older binaries cannot open baseline
4. Retain the upgraded database separately if it contains subsequent writes.


## Upgrade existing baseline 4 databases after v0.4.2

v0.4.2 added the `idx_release_sessions_disconnected_at` index without an
upgrade path for existing baseline-4 databases. Those databases were rejected
with “physical schema has 58 objects; expected 59” and misleading advice to
create a fresh 0.3.x database.

The baseline-4 repair recognizes that exact historical schema and adds the
missing index without changing stored rows or the baseline-4 stamp.
The session-consistency release also accepts both baseline-4 variants and
upgrades them transactionally to baseline 5, preserving existing data and
adding acknowledgement replay metadata. See
[the session protocol migration and rollout guide](release-session-protocol.md)
for the required SDK compatibility changes and backup/restore procedure.
Stop KMS, take a backup, and start the corrected binary against the existing
database. No fresh database or manual SQL repair is required.
Validation accepts this supported predecessor without modifying it. Other
schema differences remain rejected, with missing, unexpected, or changed
objects named in the error. Preserve rejected databases and use a compatible
binary or a supported migration.


The versioned protection-transition update within this greenfield `0.3.x`
contract changes SecretService and SDK signatures, but not the SQLite table
layout, application configuration schema, release-entry schema, or release
digest format. Bind, unbind, and binding-key rotation now create a new version;
operators must deploy a newly created release before retiring and purging the
old version.

## Concept mapping

A namespace is a fixed `(env, app)` pair. Flat, prefixed keys become a
namespace plus a **relative** key; the old `/prod/gradethis/...` path string
survives as a display form and optional client-side SDK/CLI convenience, never
as a server-side wire or storage field.

| SuhaibParameterStore | This service |
|---|---|
| flat key, e.g. `gradethis_TWILIO_ACCOUNT_SID` | namespace `prod/gradethis` + relative key `gradethis-twilio-account-sid` (`slug` lowercases and replaces `_` with `-`; it does not strip prefixes) |
| `ParameterStoreKey` | `SecretValue` / `ParameterValue` key — a **relative** key (or an absolute `/env/app/key` for cross-namespace reads) |
| `ParameterStoreSecret` (per-key access secret) | Retired; configure KMS client identity and namespace permissions |
| — | optional declaration-only binding key (`BindKey` / `bind_key` / `bindKey`) |
| `EnvironmentVariableKey` | `SecretValue` / `ParameterValue` environment-variable option |
| `ParameterStoreValue` (dev default) | `SecretValue` / `ParameterValue` default option |
| application-managed `config/release` manifest | native immutable configuration release + atomic activation revision + Go/Python `ReleaseLoader` |
| master password entered at startup | master key file, or passphrase (argon2id) at unseal |
| — (client just held the store secret) | **client identity credential**: a per-client certificate bundle (mTLS, recommended) or a bearer token, presented on connect |
| — (keys existed as bare paths) | **namespace registration**: ordinary writes require the `(env, app)` namespace to exist; the offline importer creates it if absent |

In Go 0.3, `Secret.BindKey` and `SecretValue.BindKey` use `kmsclient.BindingKey`,
and the loader/configstore `BindingKeys` maps use `map[string]kmsclient.BindingKey`.
Wrap strings with `kmsclient.NewBindingKey(value)`, replace `key != ""` with
`key.IsSet()`, and clear declarations with `kmsclient.BindingKey{}`. Regenerate
Go configuration bindings with the updated generator. The request-scoped
`WithBindingKey(string)` and `WithPutBindingKey(string)` options remain available;
`WithBindingKeyValue(BindingKey)` and `WithPutBindingKeyValue(BindingKey)` accept
wrapped keys. The wrapper redacts supported serializers and loggers but does
not prevent deliberate reflection or guarantee memory erasure. See the
[Go SDK credential contract](sdk-go.md) for the supported paths and limits.

The new SDK is not API-compatible with `ParameterStoreConfig` by design; the
rewrite is mechanical but the API stands on its own merits. The two new rows
are the substantive additions: a machine client now proves its identity with
a certificate (or token) rather than possessing a per-key secret, and
resources live inside a namespace that has to be created first.

## Before / after: a typical gradethis config field

Before (`gradethis/be/config/config.go`):

```go
type Config struct {
    StripeAPIKey parameterstoreconfig.ParameterStoreConfig
}

func (c *Config) Init() {
    c.StripeAPIKey = parameterstoreconfig.ParameterStoreConfig{
        ParameterStoreKey:      "gradethis_STRIPE_API_KEY",
        ParameterStoreSecret:   os.Getenv("GRADETHIS_STRIPE_API_KEY_SECRET"),
        EnvironmentVariableKey: "STRIPE_API_KEY",
        ParameterStoreValue:    "sk_test_dev_only",
    }
    c.StripeAPIKey.Init(c.CommonConfig.ParamStoreClient)
}
```

After — the recommended posture is a **cert-only** client. The certificate
proves possession, and the server derives the identity (and, because the
identity is namespace-bound, the namespace) from it, so application config is
just the endpoint plus the credential — no token and no namespace string in
code:

```go
type Config struct {
    StripeAPIKey kmsclient.SecretValue
    RateLimit    kmsclient.ParameterValue
}

func Load(ctx context.Context) (*Config, error) {
    client, err := kmsclient.NewClient(kmsclient.Config{
        Endpoint: os.Getenv("PARAM_STORE_ENDPOINT"),
        // Cert-only identity: the client certificate authenticates,
        // and the namespace is discovered from the bound identity via WhoAmI.
        // No Token, no Namespace needed here.
        TLS: kmsclient.MTLSFromFiles(
            os.Getenv("KMS_CLIENT_CERT_FILE"),
            os.Getenv("KMS_CLIENT_KEY_FILE"),
            os.Getenv("KMS_CA_FILE"), // trusts the operator-provided server cert
        ),
    })
    if err != nil {
        return nil, err
    }
    cfg := &Config{
        StripeAPIKey: kmsclient.SecretValue{
            Key:     "gradethis-stripe-api-key",    // importer preserves the source prefix
            BindKey: kmsclient.NewBindingKey(os.Getenv("STRIPE_API_KMS_BIND_KEY")), // only if this version is bound
            EnvVar:  "STRIPE_API_KEY",              // env override still wins
            Default: "sk_test_dev_only",            // dev only
        },
        RateLimit: kmsclient.ParameterValue{
            Key:     "rate-limit",                  // relative
            Default: "100",
            // Hot-reloads by default; read with cfg.RateLimit.Get().
            // Set Static: true for a boot-time-only read.
        },
    }
    if err := client.Resolve(ctx, cfg); err != nil { // hydrates every field
        return nil, err
    }
    return cfg, nil
}
```

Notes:

- **Keys are relative.** `Key: "gradethis-stripe-api-key"` resolves inside the client's
  namespace. Use an absolute `Key: "/staging/gradethis/rate-limit"` only to
  reach another namespace (subject to policy).
- **Token is optional.** A token-authenticated client instead sets
  `Token: os.Getenv("PARAM_STORE_TOKEN")` and no `TLS` cert — but that only
  works where the namespace's allowed auth methods include `"token"` (new
  namespaces are mTLS-only by default; see below).
- **Namespace is optional in config.** Leave `Config.Namespace` empty to
  discover it from the identity; set it explicitly (`Namespace:
  "prod/gradethis"`) if the identity is unbound or you want to skip the
  `WhoAmI` round trip. A relative key on a client with neither a namespace
  nor a bound identity fails fast with `ErrNoNamespace`, naming the key.
- **Hot reload is on by default.** `ParameterValue` fields track the store at
  runtime; there is no `Dynamic` flag anymore. Opt out per field with
  `Static: true`.

Resolution order per field is unchanged from the old behavior: env var
override → store → default → startup error naming the missing key.

The Python SDK is the mirror image of this (`namespace="prod/gradethis"`
optional, `SecretValue("stripe-api-key")`, `ParameterValue("rate-limit")`
hot-reloading by default) — see [`sdk-python.md`](sdk-python.md).

The Node.js migration uses the same precedence and defaults, with TypeScript
option names in `camelCase`. Keep the client and non-static parameters alive
for the process lifetime, and close them during graceful shutdown:

```ts
import {
  createClient,
  mtlsFromFiles,
  ParameterValue,
  SecretValue,
} from "@suhaibinator/kms";

function requiredEnvironment(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

const client = createClient({
  endpoint: requiredEnvironment("PARAM_STORE_ENDPOINT"),
  credentials: mtlsFromFiles(
    requiredEnvironment("KMS_CLIENT_CERT_FILE"),
    requiredEnvironment("KMS_CLIENT_KEY_FILE"),
    requiredEnvironment("KMS_CA_FILE"),
  ),
  // namespace may be omitted for a namespace-bound identity
});

const config = {
  stripeApiKey: new SecretValue("gradethis-stripe-api-key", {
    ...(process.env.STRIPE_API_KEY_TOKEN
      ? { token: process.env.STRIPE_API_KEY_TOKEN }
      : {}),
    ...(process.env.STRIPE_API_KMS_BIND_KEY
      ? { bindKey: process.env.STRIPE_API_KMS_BIND_KEY }
      : {}),
    envVar: "STRIPE_API_KEY",
    default: "sk_test_dev_only",
  }),
  rateLimit: new ParameterValue("rate-limit", { default: "100" }),
};

await client.resolve(config);
// Explicit plaintext access only at the consumer boundary:
configureStripe(config.stripeApiKey.text());
```

See the [TypeScript SDK guide](../sdk/typescript/README.md) for disposal,
fallback, and secret-redaction rules. Do not import the Node client into a
browser; a serverful application may publish a deliberately allowlisted
non-sensitive projection through the optional Next.js adapter.

## Replacing an application-managed `config/release` manifest

If the application currently watches a parameter such as `config/release`
whose JSON body points to versions of other keys, migrate that orchestration to
a native release. Do not include the old manifest parameter itself in the new
release.

1. Inventory every alias and exact parameter/secret version. Creation can
   accept a label, but KMS resolves it before persistence; explicit versions
   make the migration artifact easiest to review.
2. Optionally register a Draft 2020-12 schema for the alias-keyed **parameter**
   object. Secrets are excluded from that object.
3. Create and validate the immutable release without activating it.
4. Deploy release-aware replicas with locally distributed
   alias-keyed binding keys required by the exact pinned versions, then
   activate with compare-and-swap.
5. Monitor per-instance `applied` state and remove the old manifest watcher
   only after the dual-run window succeeds.

```yaml
# runtime-release.yaml
namespace: prod/gradethis
name: runtime
schema_version: 1
entries:
  - {alias: permissions, kind: parameter, key: config/groups/permissions, version: 12}
  - {alias: rate_limits, kind: parameter, key: config/groups/rate-limits, version: 8}
  - {alias: db_password, kind: secret, key: db-password, version: 3}
  - {alias: session_signing_key, kind: secret, key: session-token-secret, version: 7}
```

```bash
parameter-store release create runtime-release.yaml \
  --endpoint "$PARAM_STORE_ENDPOINT" --token "$ADMIN_TOKEN" \
  --ca "$KMS_CA_FILE"
parameter-store release validate prod/gradethis runtime 1 --schema-version 1 \
  --endpoint "$PARAM_STORE_ENDPOINT" --token "$ADMIN_TOKEN" \
  --ca "$KMS_CA_FILE"
parameter-store release activate prod/gradethis runtime 1 --schema-version 1 \
  --expected-current-version 0 \
  --endpoint "$PARAM_STORE_ENDPOINT" --token "$ADMIN_TOKEN" \
  --ca "$KMS_CA_FILE"
```

The Go process replaces manifest watching, parallel ad hoc reads, and apply
bookkeeping with one loader:

```go
schemaVersion := uint64(1) // Select the schema compiled into this application.
loader, err := kmsclient.NewReleaseLoader(client, kmsclient.ReleaseLoaderConfig{
    SchemaVersion: &schemaVersion,
    Name: "runtime",

    BindingKeys: map[string]kmsclient.BindingKey{
        "db_password": kmsclient.NewBindingKey(os.Getenv("DB_PASSWORD_KMS_BIND_KEY")),
    },
})
if err != nil { return err }
return loader.Run(ctx, func(ctx context.Context, snapshot kmsclient.ReleaseSnapshot) (
    kmsclient.PreparedRelease, error,
) {
    return decodeValidateAndPrepare(ctx, snapshot)
})
```

Python uses `ReleaseLoader(client, ReleaseLoaderConfig(name="runtime", schema_version=1, ...))`
and synchronous `loader.run(prepare)`, or the event-loop-native
`AsyncReleaseLoader`, with the same resolution, cancellation,
prepare/commit/abort, last-known-good, and acknowledgement guarantees. The
lower-level Go and Python loaders decode explicitly and do not infer schemas.
Go applications may opt into the additive [`kms-config-gen` managed
layer](managed-go-configuration.md). Python v0.3 provides the equivalent
Pydantic-based `kms-config-gen-py` layer, which emits a typed binding, strict
release schema, and machine contract; see the
[`Python managed configuration guide`](../sdk/python/MANAGED_CONFIG.md).

TypeScript uses `await client.createReleaseLoader({ name: "runtime", schemaVersion: 1n })` and
`await loader.run(prepare, signal)`. Decode and validate the complete
`ReleaseSnapshot` before returning `{ commit, abort }`; keep `commit`
synchronous and infallible so the application snapshot swaps atomically. Pass
binding keys through the alias-keyed `bindingKeys` object. A complete
compile-checked example is in
[`sdk/typescript/examples/release.ts`](../sdk/typescript/examples/release.ts).

Roll back by reactivating any retained immutable version:

```bash
parameter-store release rollback prod/gradethis runtime 1 --schema-version 1 \
  --endpoint "$PARAM_STORE_ENDPOINT" --token "$ADMIN_TOKEN" \
  --ca "$KMS_CA_FILE"
```

Use the Releases frontend or `parameter-store release subscribers
prod/gradethis runtime --schema-version 1` until every expected instance reports the target as
`applied`. Replicas apply independently—version 1 has no fleet-wide barrier.
An activation racing immediately after a loader's final active read is handled
as the next candidate, so do not treat activation as a distributed commit.

## `0.3.x` database cutover

`0.3.x` is a greenfield storage and protocol baseline. Its baseline
materializer describes only the new schema; the old migration chain and repair
paths are intentionally gone. A `0.3.x` binary recognizes a database only when
that baseline was freshly materialized. It does not mutate, repair, or infer a
transition from any `0.2.x` database.

Back up the old installation for rollback/audit, initialize a new database
with the `0.3.x` binary, and import or reseed the desired resources. Do not
point `0.3.x` at the old SQLite file and do not copy old release rows: release
digests and entries changed, and the old client-bound cryptographic payload has
no compatibility contract. Distribute new binding keys separately and build
new releases after the data is present. See
[`binding-keys.md`](binding-keys.md) for the credential and purge model.

`parameter-store import` is deliberately retained as a bootstrap ingestion
tool, not as KMS schema compatibility. Its SQLite input is the distinct
SuhaibParameterStore `parameters(key, value)` schema; it also accepts neutral
JSON. It writes ordinary current-model secrets into the fresh `0.3.x`
destination through `PutSecret`. It cannot open, repair, copy, or translate a
`0.2.x` KMS database, release, ciphertext, or protocol message.

## Steps

1. **Stand up the service** and initialize it:
   ```bash
   parameter-store init --sqlite-path /var/lib/parameter-store/kms.db \
       --kek-file /etc/parameter-store/master.key \
       --admin bootstrap --cert-dir ./admin-creds
   # Or, if config.yaml already sets storage.sqlite_path and
   # encryption.kek_file, init reads them too:
   #   parameter-store init --config /etc/parameter-store/config.yaml \
   #       --admin bootstrap --cert-dir ./admin-creds
   parameter-store serve --config /etc/parameter-store/config.yaml
   ```
   `init` also creates the built-in CA. `--cert-dir` issues the bootstrap
   admin's client certificate (`bootstrap.crt`/`bootstrap.key`) next to its
   one-time token: with TLS enabled the admin needs **both** to run the
   commands below (`--cert`/`--key` alongside `--token`). See
   [`operations.md`](operations.md#admin-credentials-and-browser-setup).
2. **Create the namespace and the gradethis client identity.** The namespace
   must exist before anything is written into it, and new namespaces default
   to **mTLS-only**. Create `prod/gradethis`, then a client identity **bound
   to it** with a certificate bundle:
   ```bash
   # namespace prod/gradethis (mTLS-only by default), then a bound client
   # identity "gradethis-be" issued a cert bundle (key returned once).
   #   parameter-store admin namespace create --env prod --app gradethis
   #   parameter-store admin identity create gradethis-be \
   #       --namespace prod/gradethis --auth mtls --ttl 90d --out ./gradethis-be/
   ```
   Because the identity is bound to the namespace, it may read secrets and
   parameters there with **no policy** (the implicit home-namespace grant), so
   gradethis config stays "endpoint + credential" only. Writes and any
   cross-namespace access still require explicit policy. Add `"token"` to the
   namespace's allowed methods only if a token-authenticated client is
   genuinely required. (Command detail lives in [`operations.md`](operations.md).)
3. **Import** existing data (dry-run first). Import now maps flat keys into a
   namespace via `--env`/`--app`; each old key becomes a relative key
   (`gradethis_STRIPE_API_KEY` → `gradethis-stripe-api-key`):
   ```bash
   parameter-store import --from parameterstore.db \
       --env prod --app gradethis --dry-run
   parameter-store import --from parameterstore.db \
       --env prod --app gradethis --report tokens.txt
   ```
   `--from` accepts the legacy SQLite database's `parameters(key, value)`
   table, a JSON object (`{"KEY":"value"}`), or a JSON array
   (`[{"key":"KEY","value":"value"}]`). Non-string JSON values retain their
   JSON encoding and are still imported as `text/plain` secrets.

   A dry-run report contains only the old-key → display-path mapping. A real
   store that report securely, distribute the tokens into gradethis config,
   then delete it. The report is arrow-delimited plain text, not CSV.
   Import commits one secret at a time and writes the report last, so a later
   failure can leave partial writes without a complete token report. Inspect
   the destination before retrying; a retry creates new versions and can
   rotate tokens. (Import details: [`operations.md`](operations.md).)
4. **Dual-run**: point gradethis dev/staging at the new SDK; keep the old
   store running. Verify every value through application-level assertions or
   a staging boot that exercises every required field; this repository does
   not include a separate migration comparison command.
5. **Cut over production**, then decommission SuhaibParameterStore.

## Acceptance checklist

- [ ] gradethis builds and boots with only the new SDK.
- [ ] The `prod/gradethis` namespace exists and gradethis's identity is bound
      to it (app config is endpoint + credential only).
- [ ] All imported secrets resolve to identical values during dual-run.
- [ ] Env-var overrides and dev defaults behave exactly as before.
