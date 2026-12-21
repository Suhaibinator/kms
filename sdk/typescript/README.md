# `@suhaibinator/kms`

Framework-neutral Node.js SDK for the KMS parameter store and atomic
configuration releases. It provides TLS/mTLS transport, namespace-aware reads
and writes, declarative values, shared hot-reload watches, safe secret wrappers,
atomic release loading, public-policy publishing primitives, and an optional
serverful Next.js adapter.

The SDK requires Node.js 22 or newer and is ESM-only. CI qualifies the complete
release gate on Node.js 22, 24, and 26. TypeScript 7 is the supported compiler
major; older compilers are not supported. The release gate compiles packed-package
consumers with the pinned TypeScript 7 compiler. The KMS transport is server-only: never import the package root from browser code. The only
browser entry point is `@suhaibinator/kms/next/client`, which consumes an
explicitly allowlisted public HTTP projection and never connects to KMS.

The [complete public API and compatibility reference](https://github.com/Suhaibinator/kms/blob/main/docs/sdk-typescript-api.md)
lists every stable export, lifecycle boundary, and intentional language
difference.

## Installation

GitHub's npm registry requires authentication, including for public packages.
Configure the package scope with a classic personal access token that has
`read:packages`, then install the SDK:

```bash
npm config set @suhaibinator:registry https://npm.pkg.github.com
npm config set //npm.pkg.github.com/:_authToken "$GITHUB_PACKAGES_TOKEN"
npm install @suhaibinator/kms
```

For the optional Next.js adapter, install compatible peer dependencies too:

```bash
npm install next react
```

## Create a client

Production clients should authenticate with mTLS. The CA file below must trust
the KMS **server** certificate; it is not the service's built-in
client-certificate issuer. Follow the
[production mTLS onboarding runbook](../../docs/operations.md#connect-a-production-application-with-mtls)
to create the namespace and identity and deliver these three files.

```ts
import { createClient, mtlsFromFiles } from "@suhaibinator/kms";

const client = createClient({
  endpoint: process.env.KMS_ENDPOINT ?? "kms.internal:8443",
  credentials: mtlsFromFiles(
    process.env.KMS_CLIENT_CERT_FILE!,
    process.env.KMS_CLIENT_KEY_FILE!,
    process.env.KMS_CA_FILE!,
  ),
  // Optional when the authenticated identity is bound to a namespace.
  namespace: process.env.KMS_NAMESPACE,
});

try {
  const rateLimit = await client.getParameter("rate-limit");
  const signingKey = await client.getSecret("session-signing-key");

  console.log({ rateLimit, signingKey }); // signingKey renders as [REDACTED]
  const signingKeyBytes = signingKey.bytes(); // plaintext access is explicit
  try {
    // Initialize the application signer from signingKeyBytes.
  } finally {
    signingKeyBytes.fill(0);
  }
} finally {
  await client.close();
}
```

If an external issuer renews your workload certificate on disk, pass
`{ reloadIntervalMs: 30_000 }` as the fourth argument to `mtlsFromFiles`.
The client follows projected file updates, checks the new connection with
`WhoAmI`, and moves watches and release streams to the renewed certificate.
Use this option with a tokenless workload identity. The three-argument form
reads the files once. See [certificate renewal](../../docs/sdk-typescript-api.md#automatic-workload-certificate-reload)
for the handover and failure behavior.

Use `tlsFromFiles(caFile)` for server-authenticated TLS with a bearer token.
Cleartext requires the explicit `insecure: true` option and is intended only
for a trusted local development server:

```ts
const local = createClient({
  endpoint: "127.0.0.1:8443",
  namespace: "dev/example",
  token: process.env.KMS_TOKEN,
  insecure: true,
});
```

`close()` is idempotent and cancels SDK-owned streams, reconciliation, and
queued callbacks. Unary calls have a five-second default deadline; pass an
earlier `deadline` or an `AbortSignal` per operation when needed.

## Keys, versions, and precision

Relative keys, such as `billing/stripe-key`, resolve in the configured or
identity-bound namespace. An absolute display path such as
`/staging/example/rate-limit` makes a cross-namespace request, subject to
authorization. Interior slashes remain part of the key.

Version, revision, and timestamp fields originating as protobuf `uint64` are
always `bigint`. Never coerce them to `number`. Public JSON/HTTP contracts use
canonical decimal strings; use `formatRevision` and `parseRevision` at that
boundary.

To request an exact version or label:

```ts
const pinned = await client.getParameter("rate-limit", { version: 7n });
const previous = await client.getSecret("session-signing-key", {
  label: "previous",
  bindingKey: process.env.SIGNING_KEY_BINDING_KEY,
});
```

Binding changes and binding-key rotation create one new current version, so
callers read current metadata and submit its version as a compare-and-swap
guard. Historical versions remain unchanged under their original key:

```ts
const bindingKey = process.env.SIGNING_KEY_BINDING_KEY!;
const nextBindingKey = process.env.SIGNING_KEY_NEW_BINDING_KEY!;
const metadata = await client.getSecretMetadata("session-signing-key");
await client.rotateSecretBindingKey("session-signing-key", {
  expectedCurrentVersion: metadata.labels.current,
  bindingKey,
  newBindingKey: nextBindingKey,
});
```

Bound-cohort and unbound-version purges both require their exact prior-preview
guards. A purge rejects locally unless its revision is
positive and its affected versions are a non-empty, strictly ascending list of positive `bigint` values. The
server validates the current binding key before rejecting an identical
replacement, so credential failures retain their canonical behavior.
`PurgeCleanupPendingError` means either purge committed logically but active
SQLite/WAL cleanup remains pending; no purge result accompanies the error. Do
not retry a cohort purge with the retired key or an unbound purge as though its
preview were still live.

## Declarative values and hot reload

Resolution order is a non-empty environment override, then KMS, then an
allowed non-empty default. Missing values and configuration errors are
reported together by `client.resolve`. Parameters hot-reload by default;
secrets are resolved once and remain redacted during implicit rendering.

```ts
import { ParameterValue, SecretValue } from "@suhaibinator/kms";

const config = {
  database: {
    password: new SecretValue("db-password", {
      token: process.env.DB_PASSWORD_TOKEN,
      bindKey: process.env.DB_PASSWORD_BINDING_KEY,
      envVar: "DB_PASSWORD",
    }),
  },
  requestTimeout: new ParameterValue("request-timeout-ms", {
    default: "3000",
  }),
};

await client.resolve(config);
const unsubscribe = config.requestTimeout.onChange((_oldValue, newValue) => {
  console.info("request timeout updated", newValue);
});

const timeoutMs = Number.parseInt(config.requestTimeout.get(), 10);
const passwordBytes = config.database.password.bytes();

// At application shutdown:
unsubscribe();
await config.requestTimeout.dispose();
await client.close();
```

Set `static: true` on a `ParameterValue` for a boot-time-only read. Defaults are
used for `not_found` by default. Broader fallback requires
`fallbackToDefaultsOnError: true`; namespace and wiring errors still fail
closed.

## Watches

`client.watch` subscribes to the client's namespace. The SDK shares one
bidirectional stream, resumes by revision, fences stale events, acknowledges
heartbeats, reconnects with jittered backoff, and periodically reconciles.

```ts
const unwatch = await client.watch((event) => {
  if (event.type === "put") {
    console.info(event.path, event.revision);
  }
});

// Stop only this observer; close the client to stop all SDK work.
unwatch();
```

Callbacks run outside the stream-apply path and settle serially behind a
bounded queue. They should still remain small: synchronous CPU work blocks the
Node.js event loop, while a never-settling promise makes later notifications
fill and eventually be dropped from the queue without delaying state updates.

## Atomic configuration releases

`ReleaseLoader` resolves every entry at its exact version, verifies the
server-returned resource identity, content, and deterministic release digest,
and calls `prepare` before an infallible synchronous `commit`. Both `commit`
and `abort` must return exactly `undefined`; Promise-returning callbacks fail
closed. A newer candidate aborts superseded work. After the first successful
commit, a rejected candidate preserves the last-known-good value.

```ts
import type { PreparedRelease, ReleaseSnapshot } from "@suhaibinator/kms";

let active: Readonly<{ requestTimeoutMs: number }> | undefined;
const loader = await client.createReleaseLoader({ name: "runtime", schemaVersion: 0n });

await loader.run(async (snapshot: ReleaseSnapshot): Promise<PreparedRelease> => {
  const raw = snapshot.parameter("request_timeout")?.value();
  const requestTimeoutMs = Number(raw);
  if (!Number.isInteger(requestTimeoutMs) || requestTimeoutMs <= 0) {
    throw new Error("request_timeout must be a positive integer");
  }
  const candidate = Object.freeze({ requestTimeoutMs });

  return {
    commit() {
      active = candidate;
    },
    abort() {},
  };
});
```

Supply `bindingKeys` by release alias for bound secret versions. Identity
authentication and namespace authorization apply to every resource read.

## Public policy and Next.js

The framework-neutral `definePublicProjection` and `createPolicyPublisher`
helpers derive browser-safe JSON from one atomic application snapshot. The
allowlist is explicit: adding a private policy field cannot publish it.
Backend validation remains authoritative, and a stale browser receives a
structured `policy_changed` result containing the current public projection.

The optional adapters are split by trust boundary:

- `@suhaibinator/kms/next/server` requires the Next.js Node runtime and owns
  process-local lifecycle, server reads, validation, and the public Route
  Handler.
- `@suhaibinator/kms/next/client` is a Client Component hook that reads only
  the public HTTP response and can install a `policy_changed` response without
  reloading the page.

See the
[`next-serverful` example](https://github.com/Suhaibinator/kms/tree/main/sdk/typescript/examples/next-serverful)
for a minimal App
Router integration. It intentionally lives outside this repository's embedded
static-export frontend, which has no Node server runtime.

## Errors and secrets

Branch on bounded error codes rather than transport text:

```ts
import { isKmsError } from "@suhaibinator/kms";

try {
  await client.getParameter("optional-feature");
} catch (error) {
  if (isKmsError(error, "not_found")) {
    // Handle the documented absence case.
  } else {
    throw error;
  }
}
```

`PurgeCleanupPendingError` is the distinct post-commit outcome for either purge
kind when SQLite artifact cleanup is still pending. The logical purge has
already happened, no mutation result accompanies the error, and KMS has failed
closed. Do not retry a bound-cohort purge with the retired key or an
unbound-version purge as though its preview were still live. Handle this class
separately from an ordinary `unavailable` error and restore service by completing
the documented database cleanup/reopen procedure.

`Secret`, `SecretValue`, and release secrets redact string conversion, JSON,
and Node inspection. Their byte accessors return defensive copies. Once an
application explicitly extracts plaintext, that copy is ordinary application
memory and must not be logged, serialized, sent to a browser, or retained
longer than necessary.

## Generated managed configuration

The optional `@suhaibinator/kms/configstore` entry point lets generated
bindings strictly decode a complete release, compare source-owned defaults,
publish an immutable typed generation, and reject runtime changes to
restart-required fields. Declare the application-owned root type beside a
versioned descriptor; the descriptor contains structure and policy, never
defaults, secret values, or physical KMS paths:

```ts
// src/config.ts
import type { Secret } from "@suhaibinator/kms";

export interface RuntimeConfig {
  requestTimeoutMs: number;
  databasePassword: Secret;
}
```

```json
{
  "format": "kms-config-descriptor/v1",
  "source": { "module": "./config.js", "type": "RuntimeConfig" },
  "groups": [
    {
      "alias": "runtime",
      "fields": [
        {
          "property": "requestTimeoutMs",
          "jsonName": "request_timeout_ms",
          "reload": "hot",
          "views": ["worker"],
          "type": { "kind": "integer", "bits": 32 }
        }
      ]
    }
  ],
  "secrets": [
    {
      "property": "databasePassword",
      "alias": "database_password",
      "reload": "restart",
      "views": ["worker"]
    }
  ]
}
```

Generate and commit the binding, Draft 2020-12 parameter schema, and machine
contract:

```bash
kms-config-gen-ts \
  --descriptor config.kms.json \
  --binding-output src/config.generated.ts \
  --schema-output config/runtime.schema.json \
  --contract-output config/runtime.contract.json
```

The generated `Store` accepts source-owned defaults and application validation.
A normal `KmsClient` owns its release lifecycle:

```ts
import { Secret } from "@suhaibinator/kms";
import { Store } from "./config.generated.js";

const store = new Store(
  {
    requestTimeoutMs: 3000,
    // Plaintext never belongs here; a declaration-only binding key is allowed.
    databasePassword: new Secret("", {
      bindKey: process.env.DATABASE_PASSWORD_KMS_BINDING_KEY,
    }),
  },
  (candidate) => {
    if (candidate.requestTimeoutMs <= 0) {
      throw new Error("requestTimeoutMs must be positive");
    }
  },
);

const manager = await store.start(client, {
  release: "runtime",
  onDefaultMismatch(report) {
    // The report is secret-aware and path-bounded. Forward it to local telemetry.
    console.error(String(report));
  },
  onApplied(report) {
    // Fires after every published generation: startup (with the canonical
    // non-secret group documents) and each reload (with the changed fields).
    console.info(String(report), report.phase === "runtime" ? report.changed() : report.groups());
  },
});

const active = store.current();
console.info(active.worker().requestTimeoutMs, active.release.version);

// At shutdown, stop the manager before its client transport.
manager.stop();
await manager.wait();
await client.close();
```

### Run with local configuration

Regenerate bindings after upgrading the SDK to get `createLocalStore`.
Using the `RuntimeConfig` and descriptor above, the application can supply
parameters and secrets directly without creating a client:

```ts
import { Secret } from "@suhaibinator/kms";
import type { ConfigManager } from "@suhaibinator/kms/configstore";
import type { RuntimeConfig } from "./config.js";
import { createLocalStore } from "./config.generated.js";

const defaults: RuntimeConfig = {
  requestTimeoutMs: 3000,
  databasePassword: new Secret(),
};
const { store, manager } = await createLocalStore(
  {
    ...defaults,
    requestTimeoutMs: 1000,
    databasePassword: new Secret(process.env.DATABASE_PASSWORD ?? ""),
  },
  async (candidate) => {
    if (candidate.requestTimeoutMs <= 0 || !candidate.databasePassword.isSet) {
      throw new Error("positive timeout and database password required");
    }
  },
);
const lifecycle: ConfigManager = manager; // also accepts ManagedConfigManager
await lifecycle.waitUntilReady();
console.info(store.current().worker().requestTimeoutMs, lifecycle.status().source);
lifecycle.stop();
await lifecycle.wait();
```

Local construction validates field codecs and awaits the application validator,
clones inputs and validated output, and strips secret binding keys. Empty
secrets are allowed if your validator permits them. Check required secrets with
`isSet`: it is true for any secret resolved from KMS, including an empty
(zero-byte) one, while a locally constructed `Secret` is set only when it
carries bytes. `isEmpty` only reports that there are no bytes. Validation failures are
redacting `CandidateError`s. No callbacks, release identity, credentials, or
network connection are required.

The local manager reports `source: "local"`, `state: "applied"`, and
`ready: true`. Release identities/versions are zero, candidates/applied are
`1n`, and reconnects, rejections, and divergence are zero. Readiness and wait
resolve immediately; repeated stop/wait calls leave snapshots readable.
Managed managers report `source: "kms"` and implement the same `ConfigManager`
interface. A local store cannot subsequently be started against KMS.

Select local or managed construction explicitly in your application. Local
configuration stays fixed until process restart; env loading and overrides
belong to the application. There is no automatic fallback on KMS failure and
no schema, contract, or server migration.

`consoleCallbacks(logger, { component })` from `@suhaibinator/kms/configstore`
is a ready-made `Callbacks` implementation (mirroring Go's `SlogCallbacks`)
that renders mismatches, applied generations, per-group startup snapshots,
per-field reload changes, and rejections as fixed structured log records:

```ts
import { consoleCallbacks } from "@suhaibinator/kms/configstore";

const manager = await store.start(client, {
  release: "runtime",
  ...consoleCallbacks(console, { component: "api" }),
});
```

Generated preparation must do all fallible decode/validation work before its
synchronous `publish` callback. Divergence from source defaults is never a
startup failure: the candidate is applied and `onDefaultMismatch` reports it
(severity `"error"`, at startup and on every reload), so a process can always
restart onto whatever release is active while the report signals that code and
KMS need reconciling. The applied acknowledgement carries only a divergence
flag and field count. A runtime candidate changing any restart-required field
is rejected as a whole while the last-known-good snapshot remains active.

The generated binding also exports `verifyReleaseDefaults(client, defaults,
{ namespace, release?, profile? })` for CI: it hashes every parameter group
with `parameterHash` (the canonical JSON form shared with the Go SDK and the
server) and asks KMS which aliases of the active release differ. No value
travels in either direction; the `VerifyResult` exposes `passed()`,
`failures()`, and a value-free `report()`. The RPC requires the
`configuration-release:verify-defaults` operation and is rate limited per
identity; `RateLimitedError` means the budget is spent, so wait for the window
to reset instead of retrying.

Generated verification selects the binding's embedded schema digest. For custom
schema-free inputs, call `verifyDefaults` from `@suhaibinator/kms/configstore`
with `input.schemaSha256: ""` and `options.schemaVersion: 0n`. Numeric selection
and a nonempty input digest are mutually exclusive, so generated bindings reject
numeric overrides. Results retain the resolved `schemaVersion`, including zero,
in the returned object, JSON, and human report.

```ts
import { verifyReleaseDefaults } from "./config.generated.js";

const result = await verifyReleaseDefaults(client, defaults, { namespace: "prod/api" });
console.info(result.report());
if (!result.passed()) process.exitCode = 1;
```

The generated binding, schema, and contract are application artifacts. Run the
same command with `--check` (or `--verify`) in CI so the descriptor cannot drift
from committed output. The library API for custom tooling is available at
`@suhaibinator/kms/configgen`.

### Enum-keyed maps

Use an `enumMap` descriptor for sparse application-owned Maps with enum keys.
For example, `Map<Role, string> | null` with numeric enum members `Unspecified = 0`
and `Admin = 3` uses this field type:

```json
{
  "kind": "enumMap",
  "key": {
    "kind": "integer",
    "bits": 32,
    "members": [{ "name": "UNSPECIFIED", "value": "0" }, { "name": "ADMIN", "value": "3" }]
  },
  "value": { "kind": "string" }
}
```

The wire value `{"ADMIN":"enabled"}` becomes a Map containing `Role.Admin`.
Only listed canonical names are accepted: numeric spellings such as `"3"`,
unknown names, and alias names are rejected. The first member with an underlying
value selects its canonical name. Members can be omitted from a map; `null`
and an empty Map remain distinct. Existing `record` descriptors continue using
string-keyed objects.

Integer member values in descriptors are canonical decimal **strings** to
preserve precision. Their values must fit the declared width/sign and signed
int64. Integer keys wider than 53 bits use `"representation":"bigint"` and
application bigint literal unions. Native numeric and string TypeScript enums
are supported without importing their runtime enum objects into generated code.

String enum keys use `"key":{"kind":"string","members":[{"name":"http","value":"http"}]}`.
Names equal their values exactly, including empty strings and whitespace.
Generated schema `propertyNames.enum` lists canonical names; numeric keys also
carry `x-kms-enum-numbers` metadata. The contract encoding is
`nullable-enum-key-map`.

Snapshots and typed views return independent Map clones. Defaults exports use
the same canonical wire names. Drift and applied reports project fields
containing enum maps into their wire object form, so JSON and local logs retain
the names and values. Map insertion order does not produce a change report or
require a restart.

For hand-written runtime bindings, use
`codecs.enumMap<Role, string>([["UNSPECIFIED", 0], ["ADMIN", 3]], codecs.string)`.
The optional third type parameter supports `ReadonlyMap<Role, string>` source
fields; the decoder creates plain Maps.

## Package boundaries and support

| Import                          | Supported runtime    | Purpose                                                |
| ------------------------------- | -------------------- | ------------------------------------------------------ |
| `@suhaibinator/kms`             | Node.js 22+          | Core client, values, watches, releases, publishing     |
| `@suhaibinator/kms/configstore` | Node.js 22+          | Optional generated managed-configuration runtime       |
| `@suhaibinator/kms/configgen`   | Node.js 22+          | Descriptor parser and deterministic artifact generator |
| `@suhaibinator/kms/next/server` | Next.js Node runtime | Server-only lifecycle and Route Handlers               |
| `@suhaibinator/kms/next/client` | React browser bundle | Public-policy refresh and stale recovery               |

The package is ESM-only. Next.js 16 and React 19 are the optional peer ranges.
CI builds an isolated, exact Next.js 16/React 19 tuple. Generated protobuf modules
are internal and are not a compatibility surface.

The `next/client` hook targets modern browsers with native `bigint`, `fetch`,
`AbortController`, and standard focus events. Its automated tests run in a DOM
simulation and the release gate builds a real Next.js App Router fixture,
inspects its browser chunks for server-only dependencies/markers, and rejects a
Client Component import of `next/server`. A real Chromium gate additionally
exercises hydration, HTTP refresh, lossless `bigint` revisions, and no-reload
`policy_changed` recovery. Chromium is the qualified browser; other modern
browsers are expected to work but are not claimed as matrix-qualified.

The public exports follow semantic versioning. Before `1.0.0`, minor releases
may still contain breaking API changes and will document them in the package
changelog. See the repository's
[public API policy](https://github.com/Suhaibinator/kms/blob/main/docs/sdk-typescript-api.md),
[parity ledger](https://github.com/Suhaibinator/kms/blob/main/docs/sdk-typescript-parity.md),
and [migration guide](https://github.com/Suhaibinator/kms/blob/main/docs/migration.md)
for compatibility details.

## Development

From `sdk/typescript`:

```bash
npm ci
npm run check
```

`npm ci`, builds, type-checks, and tests generate the protobuf binding using
the compiler and plugin pinned in `package-lock.json`. The generated source is
ignored by Git; published packages contain its compiled JavaScript and types,
so consumers do not need the schema or generators.

`npm run check` verifies types, lint, formatting, tests, consumer type
contracts, the distributable build, a real Next.js trust-boundary build, and
the publishable package manifest. The repository Makefile also exposes
`typescript`, `test-typescript`, and `check-typescript` targets.

Security reports and deployment guidance are in the package security notice.
This package is licensed under the included [MIT license](LICENSE).
