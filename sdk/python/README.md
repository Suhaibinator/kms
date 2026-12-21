# kms_paramstore — Python SDK

Release loaders require a KMS server supporting release sessions and instance
targets. Unsupported servers fail with an upgrade-required error; loaders never
fall back to legacy release acknowledgements. Each `run()` starts a new session,
while transport reconnects retain that session and replay the original event
sequence, timestamp, and payload in sequence order. An unchanged applied target
does not create new lifecycle events. Target revisions, rather than release
versions or fleet activation revisions, order release attempts (including pins
and rollbacks). These requirements apply equally to sync and async loaders;
ordinary parameter subscriptions are unaffected.

The real-server conformance harness runs
`scripts/release_conformance_client.py sync` and `... async` against its temporary
TLS server and TCP proxy. It supplies `ENDPOINT`, `TOKEN`,
`CA_FILE`, `NAMESPACE`, `SCHEMA_VERSION`, `RELEASE`, and `INSTANCE` (each prefixed
with `KMS_CONFORMANCE_`). The driver resolves and commits the provisioned release,
keeps watching across forced transport disconnects, and stops on SIGTERM. The
host test checks persisted, live, and HTTP state before and after reconnect;
this driver is for the local test harness, not production operation.

Python client for the KMS parameter store and secret management service. It hides
gRPC boilerplate, supports TLS/mTLS, caches parameter reads, redacts secrets in logs and
errors, resolves declarative config fields, and hot-reloads parameters over the
watch stream.

Requires Python 3.10+.

## Install

```bash
pip install -e sdk/python
# Published releases are wheel assets on GitHub (replace both versions):
python -m pip install \
  https://github.com/Suhaibinator/kms/releases/download/v0.3.0/kms_paramstore-0.3.0-py3-none-any.whl
```

Runtime dependencies are `grpcio`, `protobuf`, and `pydantic>=2.13,<3`.
The build derives the gRPC/protobuf minimum versions from the generated stubs.
Wheels include those stubs under `kms_paramstore/_gen/`; using a wheel does not
require a compiler. Source and editable installs automatically install the
pinned generator in an isolated build environment.

## Quick start

```python
from kms_paramstore import Client, mtls_from_files

with Client(
    "parameter-store.prod.internal:8443",
    tls=mtls_from_files("app.crt", "app.key", "server-ca.crt"),
) as client:
    db_password = client.get_secret("postgres-password")   # relative to the namespace
    print(db_password)            # -> [REDACTED]
    connect(db_password.value)    # explicit access to plaintext bytes

    rate = client.get_parameter("rate-limit")
```

Follow the
[production mTLS onboarding runbook](../../docs/operations.md#connect-a-production-application-with-mtls)
to create the application's namespace and identity. `app.crt`/`app.key` are
the per-application credentials issued by KMS; `server-ca.crt` comes from the
operator and trusts the KMS serving certificate. A namespace-bound identity
discovers its namespace through `WhoAmI`, so no token or explicit namespace is
needed here.

`get_secret` returns a `Secret` that renders as `[REDACTED]` in `str`, `repr`,
f-strings, `%`-formatting, and logging. Plaintext is only reachable through the
explicit `.value` (bytes) / `.string_value` (str) properties.

## Namespaces and keys

A namespace is a fixed `(env, app)` pair, written `"env/app"`. Set it once on the
client; every key you pass is then resolved SDK-side:

- a **relative** key (`"rate-limit"`, `"billing/stripe-key"`) is looked up in the
  client's namespace — interior slashes are just part of the name;
- an **absolute** `"/env/app/key"` addresses another namespace directly (the
  cross-namespace escape hatch).

`namespace` is optional. When omitted, the client discovers it once via `WhoAmI`
from a namespace-bound identity (mTLS cert or token). An unbound identity plus a
relative key raises `NoNamespaceError` — pass `namespace=` or use an absolute
path. `client.who_am_i()` returns the identity the server sees
(`identity`, `kind`, `namespace`, `auth_method`); `name` remains a deprecated
v0.1 alias for `identity`.

## TLS / mTLS

The recommended posture is a **client certificate** minted by the KMS's built-in
CA: it proves possession (a stolen token alone is useless where a namespace
requires mTLS), and the server derives the identity — and thus the namespace —
from the cert, so `token` is optional. `server-ca.crt` must trust the
operator-provided server certificate; it is not the built-in client CA shown by
`admin ca show`.

```python
from kms_paramstore import Client, mtls_from_files

# Cert-only: no token, namespace discovered via WhoAmI.
client = Client(
    "parameter-store.prod.internal:8443",
    tls=mtls_from_files("app.crt", "app.key", "server-ca.crt"),
)
```

If an issuer renews mounted workload certificates, pass
`mtls_from_files("app.crt", "app.key", "server-ca.crt", reload_interval=30.0,
expected_identity="billing-api")` as `tls=` and omit `token`. The interval is
in seconds. Both clients verify the initial mTLS identity and switch connections
only after a replacement authenticates as the same client in the same namespace.
The optional `expected_identity` pins the KMS client name on first use.
Watches resume automatically. Close the client to stop polling.

With fixed credentials, `token` is accepted and sent alongside a cert when both are present. It is
required only for token-method identities, and admitted only where the namespace's
`allowed_auth_methods` includes `"token"`. Use `tls_from_files(ca_cert)` for
server-only TLS, `mtls_from_files(cert, key, ca)` for mutual TLS, or
`tls_from_bytes(ca_cert=..., client_cert=..., client_key=...)` to build credentials
from in-memory PEM. Pass the resulting `grpc.ChannelCredentials` through `tls=`.

Transport choice is fail-closed: if `tls` is omitted, construction fails unless
you pass a pre-built `channel` or explicitly set `insecure=True`. The latter is
for local development only and must not be used across an untrusted network:

```python
client = Client("localhost:8443", namespace="dev/app", insecure=True)
```

## Caching

Set `cache_ttl` (seconds) to cache `get_parameter` reads. Secret plaintext is
never cached. Parameter entries are invalidated by writes through the client
and by watch events when a subscription is active. A full watch snapshot or a
complete reconciliation listing also invalidates all cached parameter reads
in the covered namespace, including keys deleted while disconnected.

```python
client = Client(
    "host:8443",
    token="...",
    tls=tls_from_files("server-ca.crt"),
    cache_ttl=60,
)
```

## Declarative config (descriptors)

Declare store-backed fields as class attributes and resolve them all with one
call — the Python equivalent of the Go SDK's `SecretValue` / `ParameterValue` /
`Resolve` idiom.

```python
import os

from kms_paramstore import Client, SecretValue, ParameterValue

class AppConfig:
    stripe_key = SecretValue(
        "stripe-api-key",
        bind_key=os.environ["STRIPE_KMS_BINDING_KEY"],
    )
    openai_key = SecretValue("openai-api-key", env_var="OPENAI_API_KEY")
    rate_limit = ParameterValue("rate-limit", default="100")       # hot-reloads
    log_format = ParameterValue("log-format", static=True)         # boot-time only

cfg = AppConfig()
client.resolve(cfg)   # walks the object (and nested config objects) concurrently

cfg.stripe_key            # -> a redacting Secret
cfg.stripe_key.value      # -> bytes (explicit access only)
print(cfg.stripe_key)     # -> [REDACTED]
cfg.rate_limit.get()      # -> latest value, hot-reloaded unless static=True
```

`SecretValue` resolves to a `Secret`; `ParameterValue` resolves to a handle with
`.get()` and `.on_change(fn)`.

Resolution order per field: environment override (`env_var`), then a store
fetch, then `default`, otherwise a fail-fast error naming the path.

- `default` is used only when the store affirmatively reports the value **absent**
  (not found). Connectivity/auth errors fail startup, so a process never boots on
  a dev default just because the store was briefly unreachable. Pass
  `Client(..., fallback_to_defaults_on_error=True)` to opt into permissive
  fallback (a user-reviewed decision, matching the Go SDK).
- `resolve` is idempotent; already-resolved fields are left untouched, and each
  config instance holds its own resolved values.

## Hot reload

**Hot reload is on by default.** A `ParameterValue` tracks the client's watch
subscription; `.get()` always returns the latest value with no RPC, and updates
propagate to every subscribed process. This is a change from earlier versions,
where the field had to opt in with `dynamic=True` — that keyword is gone.

Pass `static=True` for a boot-time-only read (no subscription):

```python
port = ParameterValue("listen-port", static=True)   # read once at resolve
```

The **namespace `(env, app)` is the unit of subscription.** All non-static
fields in a namespace share that namespace's **single** subscription on the
shared stream, so many hot-reloading fields cost one registration.

```python
cfg.rate_limit.on_change(lambda old, new: pool.resize(int(new)))
```

For lower-level use, watch the client's whole namespace. `watch` takes **no
key pattern** — it fires for every change in the namespace, and an app that
cares about only some keys filters inside the callback:

```python
def on_event(ev):
    if not ev.key.startswith("billing/"):
        return                                        # this app's own convention
    print(ev.type, ev.namespace, ev.key, ev.value)    # ev.path -> "/env/app/key"

stop = client.watch(on_event)                         # the client's namespace
# client.watch_namespace("other/svc", on_event)       # another authorized namespace
# ... later
stop()
```

The SDK subscribes on startup and acknowledges heartbeats. After a disconnect
it resumes from the last seen revision with exponential backoff and jitter
(1s base, 60s cap). Adding a new namespace interrupts any backoff and requests
a fresh parameter snapshot for the expanded subscription, so watchers receive
existing values in that namespace. Both sync and async clients also
reconcile every 5 minutes by listing each subscribed namespace.
If listing fails or reaches the 1,000-page cap with more pages pending, the SDK
applies fetched values and skips deletion detection for that namespace.
Events are applied idempotently by revision.

Callbacks run serially on a dedicated thread for `Client` or an event-loop task
for `AsyncClient`. A slow callback delays later callbacks. A full callback
queue drops notifications while parameter handles continue to update.
Env-var-overridden values are pinned and do not hot-reload.

## Atomic configuration releases

Use the synchronous, thread-safe release loader when related values must be
resolved and installed together. Asyncio applications use `AsyncReleaseLoader`
with `AsyncReleaseLoaderConfig`; it owns independent event-loop state and an
async gRPC stream.

```python
import os

from kms_paramstore import ReleaseLoader, ReleaseLoaderConfig

loader = ReleaseLoader(client, ReleaseLoaderConfig(
    name="runtime",
    schema_version=3,
    binding_keys={"openai_api_key": os.environ["OPENAI_KMS_BINDING_KEY"]},
    validate_manifest=lambda cancel, manifest: validate_contract(manifest),
))

def prepare(cancel, snapshot):
    return decode_validate_and_prepare(cancel, snapshot)

loader.run(prepare)  # blocks; call loader.stop() from another thread to stop
```

Every loader is pinned to one schema track. Pass `schema_version` (including
`0` for an explicitly schema-free release), or pass `schema_sha256` to resolve
a registered schema once and retain the resulting numeric track across
reconnects and later `run` calls. Generated managed configuration bindings
pass their schema digest automatically.

For each exact secret pin, the loader validates live metadata and resolves a
key from `binding_keys` only when the version is bound. Missing binding keys
reject the candidate as `binding_key_unavailable`.

`run_typed_release` provides an explicit no-reflection decode step. See
[`../../docs/sdk-python.md`](../../docs/sdk-python.md#atomic-release-loading)
for lifecycle, cancellation, token-provider, and status details.

## Generated managed configuration

The optional Pydantic v2 layer generates a typed store, Draft 2020-12 schema,
and release contract; generated `create_local_store` / `create_local_store_async`
allow validated supplied configuration with no KMS connection. It also provides atomic snapshots, hot/restart policy,
defaults export, and value-free defaults verification. See
[`MANAGED_CONFIG.md`](MANAGED_CONFIG.md). Its generator rejects schemas larger
than 256 KiB; the KMS server and Go generator permit up to 1 MiB.

## Errors

All SDK errors derive from `ParamStoreError`. gRPC status codes map to
`NotFoundError`, `PermissionDeniedError`, `UnauthenticatedError`, and
`FailedPreconditionError`; other codes surface as a generic `ParamStoreError`.
`ConfigError` signals bad SDK usage (a missing endpoint, a malformed namespace,
an unconfigured `SecretValue`/`ParameterValue`); its subclass `NoNamespaceError`
is raised when a relative key is used on a client with no namespace (unbound
identity and no `namespace=`). `NotInitializedError` is raised when a declarative
field is read before `Client.resolve` has run. `PurgeCleanupPendingError` means a
bound-cohort or unbound-version purge committed but KMS closed fail-safe while
database artifact cleanup remains pending; no purge result accompanies the
exception. Do not retry a cohort purge with the retired key or an unbound purge
as though its preview were still live. No exception (or its message) ever
contains secret plaintext or credentials.

## Development

```bash
cd sdk/python
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest        # runs the suite against an in-process fake server
.venv/bin/mypy          # type-checks kms_paramstore (config in pyproject.toml)
.venv/bin/python scripts/check_distribution.py  # standalone packaging and minimum-runtime checks
```

Protobuf bindings are build output and are not committed. After editing
`proto/kms/v1/kms.proto`, rerun the editable install to regenerate them.
`grpcio-tools` is pinned in `[build-system].requires`; updating it also updates
the generated runtime minimums in package metadata. Source distributions carry
the schema and build hooks, so they can build wheels outside this repository.
