# Changelog

All notable changes to `@suhaibinator/kms` are recorded here. The project uses
[Semantic Versioning](https://semver.org/); while the package is below `1.0.0`,
a minor release may contain documented breaking changes.

## [Unreleased]

### Changed

- **Breaking:** support TypeScript 7 only. Packed declaration checks use the
  pinned TypeScript 7 compiler; remove the TypeScript 5.2 compatibility gate.

- **Breaking:** require Next.js 16 and React 19 for the optional adapter peers.
  Drop Next.js 14 and 15 and React 18 compatibility jobs.

- **Breaking:** remove per-secret access tokens from reads, writes, metadata,
  declarative values, and release loaders. Remove `secretToken`,
  `generateAccessToken`, and `secretTokenProvider` options; writes return only
  version and revision. Authenticate with the client identity and supply
  `bindingKey` / `bindingKeys` for bound versions. Missing release binding keys
  now report `binding_key_unavailable`. See the
  [database and SDK upgrade guide](https://github.com/Suhaibinator/kms/blob/main/docs/secret-token-removal.md).

- **Breaking (0.3.0):** operator-owned binding keys replace legacy per-version
  key shares. Secret reads and writes accept `bindingKey`; bind, unbind, and key
  rotation create guarded new current versions, while administrators can purge
  previewed bound cohorts or all previewed unbound versions. Release protection
  is resolved from exact immutable version metadata, generated stores privately
  extract declaration `bindKey` values, and secret plaintext caching is disabled.
- **Breaking (configstore):** a startup default mismatch is no longer fatal.
  The candidate is applied and reported through `onDefaultMismatch` with
  severity `"error"`; `allowDefaultMismatch`, the `"fatal"` severity, and
  `DefaultMismatchError` are removed. `MismatchSeverity` keeps its single
  `"error"` value and `MismatchPhase` is now an alias of the new `Phase` type.
  Migration: delete `allowDefaultMismatch: true` and any `DefaultMismatchError`
  handling around `startManagedConfig`/`Store.start`; drift is observable
  through the report, `status().defaultDivergent`, and the new `onApplied`
  callback.

### Added

- Enum-keyed managed-configuration Maps through the `enumMap` descriptor and
  `codecs.enumMap`, with canonical JSON names, typed numeric/string enum keys,
  exact bigint keys, schema key validation, defaults exports, defensive
  snapshots, and canonical object values in drift/applied reports.
- `Secret.isSet` reports whether a secret holds a value: true for every secret
  resolved from KMS, including an empty (zero-byte) one now that KMS stores
  empty secrets, and for a locally constructed secret that carries bytes.
  `isEmpty` keeps meaning "no bytes"; check required secrets with `isSet`.
- `PurgeCleanupPendingError` distinguishes the fail-closed case where a secret
  cohort or unbound-version purge committed but active database artifact
  cleanup remains pending. This outcome returns no mutation result and is not
  retry-safe with a discarded binding key or either stale preview guard.
- `onApplied(report: AppliedReport)` managed-store callback with immutable
  `phase`, `release`, `defaultDivergent`, `changed()` (`FieldChange` list,
  secrets path-only) and `groups()` (canonical non-secret parameter documents);
  generated bindings compute both, and applied acknowledgements now carry a
  value-free divergence flag and field count.
- `canonicalParameterValue` and `parameterHash` implementing the canonical JSON
  hashing shared with the Go SDK and the server, verified against the shared
  `canonical_vectors.json` test vectors.
- `KmsClient.verifyReleaseDefaults`, `configstore.verifyDefaults`, the
  generated `verifyReleaseDefaults` helper, and `RateLimitedError` for
  value-free CI verification of source defaults against the active release.
- `consoleCallbacks(logger, options?)` structured-logging `Callbacks`
  implementation mirroring the Go SDK's `SlogCallbacks`.

- Stable root, Next.js server, Next.js client, optional configstore, and
  TypeScript-native config generator package entry points.
- Node gRPC transport with TLS/mTLS, bearer metadata, operation-specific
  per-secret request fields, bounded deadlines, namespace discovery, and exact
  `bigint` protocol values.
- Typed errors, defensive redacting secrets, bounded read caching, declarative
  values, shared watches, reconciliation, and atomic release loading.
- Explicit public-policy projections, stale-client recovery contracts, and a
  first-class serverful Next.js adapter.
- Value-free watch health plus publisher, Route Handler, refresh, and recovery
  observer hooks with revision/correlation timestamps.
- Runnable core and Next.js integration examples, package security guidance,
  consumer type tests, and full release gates on Node.js 22, 24, and 26.
- A real Next.js App Router build gate that rejects server-adapter imports from
  Client Components and inspects browser chunks for server-only dependencies.
- Exact Next.js 14–16/React 18–19 peer-tuple builds, TypeScript 5.2.2
  declaration consumption, and a real Chromium public-policy recovery gate.
- `kms-config-gen-ts` deterministic binding, Draft 2020-12 schema, and machine
  contract generation with non-writing `--check`/`--verify` modes.

### Fixed

- Parameter watches now refresh cached labels after same-value writes and
  evict point reads missing from a complete namespace listing. Changing the
  watched namespaces cancels obsolete reconciliation calls.
- Concurrent `ParameterValue.init` calls share subscription failures, and
  `KmsClient` waits for async `onChange` callbacks before dispatching the next
  notification.
- Generated schema digests now hash the same whitespace-compacted JSON that
  KMS stores at registration, including schemas with integer bounds beyond
  JavaScript's safe integer range.
- Managed float codecs canonicalize signed zero so `-0` and `0` cannot cause a
  false source-default drift report.
- Default-mismatch report and error JSON encode nested `bigint` values as
  canonical decimal strings while retaining whole-value secret redaction.
- Disposed declarative values unregister their live parameter handlers, and
  watch shutdown removes external abort listeners.
- Expanded watch scopes retry a full snapshot until it arrives and preserve
  per-key revision fences; disposal cannot race a late parameter subscription.
- Authoritative snapshots and explicit tombstones invalidate ordinary
  parameter-cache reads; expanded scopes also interrupt reconnect backoff, and
  late reconciliation pages or absence sets cannot mutate a released and
  re-added namespace. Unknown delete-only paths are pruned without inventing
  value-change callbacks.
- Callback promises settle serially behind the bounded dispatcher, and
  unsubscribe/dispose fences notifications that were already queued.
- Release and managed-config identities reject non-`bigint` or out-of-range
  protocol integers at runtime.
- Protected parameter reads now forward their per-resource token and bypass
  shared caching; namespace discovery applies caller-local deadlines and
  cancellation without allowing one caller to poison a coalesced lookup.
- Ordinary parameter and secret reads now reject missing or mismatched server
  resource identities and invalid concrete versions before returning or
  caching data. In-flight tokenless reads are generation-fenced so a response
  cannot repopulate a path after a newer mutation, watch, namespace, or close
  invalidation.
- Local cancellation errors retain their original identity, while genuine
  gRPC service errors—including errors produced by a separately installed
  `grpc-js` copy—still normalize to stable SDK error codes.
- Already-cancelled callers start no shared namespace-discovery work, preventing
  an unobserved WhoAmI failure from becoming an unhandled rejection.
- Publisher observers receive an outcome only after the corresponding public
  result is safely constructed.
- A cancelled release run retains exclusivity until every owned preparation
  settles, preventing sequential runs from overlapping abort-insensitive work.
- Release-watch registration failures cancel the newly created stream before
  retrying, and reconnect jitter has a positive floor to prevent a hot loop.
- Exact release fetches preserve the server-returned resource ref, reject wrong
  or missing identities, and never cache a rejected parameter response.
- Release commit/abort and managed-config publish/abort callbacks must return
  exactly `undefined`; escaped Promise/thenable returns are observed and fail
  closed rather than being marked applied or becoming unhandled rejections.
- Next process signal hooks are explicitly cleanup-only, reject uncatchable
  signals before installation, and invoke an explicit application-owned
  termination callback after cleanup settles.
- Client and Next adapter close attempts are published before synchronous abort
  side effects, making reentrant shutdown idempotent with one shared result.
  Throwing or asynchronously rejecting application loggers and shutdown error
  observers are contained without stalling cleanup or callback delivery.
- Config generation rejects oversized descriptors before unbounded allocation,
  limits all reads to one byte beyond the 1 MiB ceiling, and fails on malformed
  UTF-8 instead of silently changing descriptor text.
- Managed configuration cloning preserves repeated `Secret` and
  `ReleaseSecret` aliases while retaining detached plaintext backing storage.

### Compatibility notes

- The core SDK is Node-only and ESM-only. Importing it in a browser or Edge
  runtime is unsupported and fails closed.
- HTTP revisions are decimal strings; Node SDK revisions and versions are
  `bigint`.
- Managed configstore parity is advertised only for capabilities marked
  `complete` in the repository parity ledger.

## Changelog process

Every pull request that changes user-visible behavior adds an entry under
`Unreleased` in one of `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, or
`Security`. At release time, move those entries beneath a version and ISO date,
then add a fresh `Unreleased` section. Breaking changes include migration
guidance and are called out in the release notes.
