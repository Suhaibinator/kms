# Security Model

This document describes the encryption, authentication, authorization, and
audit design implemented in `internal/crypto`, `internal/ca`, `internal/core`,
`internal/policy`, and `internal/keyutil`, and states plainly what the system
does and does not protect against. It is the security reference; see
[`operations.md`](operations.md) for the operational procedures (backup,
restore, key rotation) that follow from it.

## Threat model, in one paragraph

The design goal is: an attacker who obtains the SQLite database file (backup
theft, disk snapshot, stolen laptop with a dev copy) cannot recover **secret
plaintext** without also obtaining the master key. The database still exposes
parameters, configuration release/schema metadata, resource metadata,
identities, policies, and audit records, so it
must remain access-controlled. An attacker who *also* has the master key
still cannot decrypt a bound version without its operator-owned binding key,
which never touches the database. This defends against **offline theft of
secret data at rest**. It does **not** defend against a live compromise of the
running server process or deployment: code execution can read unsealed key
material or intercept a binding key as it arrives, and a compromised
application already holds its own KMS identity and declared credentials. Section
["What this does not protect against"](#what-this-does-not-protect-against)
spells this out further.

## Envelope encryption

Every secret **version** is encrypted independently under its own
Data Encryption Key (DEK):

```
plaintext secret
   | AES-256-GCM, fresh random 12-byte nonce, fresh random 32-byte DEK
   v
ciphertext + nonce           (stored in secret_versions.ciphertext / .nonce)

DEK
   | AES-256-GCM, wrapped under the active KEK
   v
encrypted_dek                (stored in secret_versions.encrypted_dek)
```

Implementation: `internal/crypto/aead.go` (`seal`/`open`, `sealPacked`/
`openPacked` — nonce and ciphertext packed as `nonce || ciphertext`, GCM tag
appended by the cipher) and `internal/crypto/envelope.go` (`Encrypt`,
`EncryptBindingKey`, `Decrypt`, `RewrapDEK`). The only algorithm implemented
is AES-256-GCM (`crypto.AlgorithmAES256GCM`); there is no unauthenticated
mode and no custom cipher.

A fresh DEK per version means nonce reuse under the same key is structurally
avoided — the nonce only ever needs to be unique per DEK, and each DEK is
used to seal exactly one value. Bound versions additionally use it as the
plaintext of one inner wrapping operation.

### Associated data (AAD) binding

Every ciphertext is bound to an associated-data string built by
`crypto.BuildAAD` from the secret's namespace, key, and version:

```
env=<env>;app=<app>;key=<key>;version=<version>
```

plus an internal domain-separation suffix appended per layer
(`|layer:value`, `|layer:dek`, `|layer:dek-inner`) so the value ciphertext,
the DEK wrap layer, and the binding-key inner layer can never be confused
for one another even though they may use overlapping key material. Because
AES-GCM authenticates the AAD, a ciphertext blob copied into a different
record, a different version, or a different layer fails authentication
immediately rather than decrypting to garbage or — worse — to a
plausible-looking wrong value. The namespace, secret name, and version are
bound as the explicit `(env, app, key, version)` tuple rather than a packed
path.

The old `type:<resource_type>` component is gone: only secrets are
envelope-encrypted (parameters are stored in plaintext, see below), so there
is no second resource type for a secret's ciphertext to be confused with, and
`(env, app, key, version)` already identifies a secret version uniquely. The
per-layer suffixes are unchanged.

### Parameters vs. secrets

Parameters are non-secret and are stored as plaintext in `parameters` /
`parameter_versions` (still gated by the same namespace-level
authorization). Secrets are always encrypted; there is no code path that
writes secret plaintext to SQLite.

## KEK management and master key acquisition

The Key Encryption Key (KEK) wraps DEKs. It is never stored in SQLite. On
startup (`internal/crypto/unseal.go`, `Unseal`), the service acquires it in
this order:

1. **Key file** (`--kek-file`, `KMS_KEK_FILE`, or `encryption.kek_file` — the
   same setting in its three spellings, resolved flag first): raw key material
   read from disk — 32 raw bytes, 64 hex characters, or base64 of 32 bytes
   (`LoadKEKMaterialFromFile`). This is the unattended path: a restart needs
   no human.
2. **Passphrase**: if no key file resolves from any of those three, a human
   passphrase is required — either pre-supplied (e.g. via
   `KMS_MASTER_PASSPHRASE`) or read interactively with a no-echo TTY prompt
   (confirmed twice on first initialization). The passphrase is stretched
   into 32 bytes of KEK material with **argon2id**
   (`DeriveKEKMaterialFromPassphrase`), using a
   random salt persisted in `key_metadata.kdf_salt` and cost parameters
   persisted as JSON in `key_metadata.kdf`. Default parameters
   (`DefaultArgon2Params`) follow RFC 9106's second recommended profile: 64
   MiB memory, 3 iterations, up to 4 threads.

If neither is available — no key file and stdin is not a TTY (and no
pre-supplied passphrase) — the service fails fast with `ErrNoKeySource`
rather than hanging a systemd unit on an invisible prompt. The offline
commands (`init`, `check`, `rotate-kek`, `import`) acquire the key through
this same path and the same resolution order, so a host that sets
`KMS_KEK_FILE` gets the unattended behavior everywhere, not just in `serve`.

**Key-check canary.** At initialization the service encrypts a fixed
plaintext (`"kms/v1 key-check canary"`) under the new KEK and stores the
result in `key_metadata.key_check` (`NewKeyCheck`). On every subsequent
unseal, `VerifyKeyCheck` decrypts this canary with the presented key; a wrong
passphrase or the wrong key file fails immediately at startup with an
actionable error, rather than surfacing later as scattered decryption
failures on live traffic.

**Which mode was used is recorded**, not guessable: `key_metadata.source` is
`"file"` or `"passphrase"`. A database initialized with a file-based key
cannot later be unlocked with a passphrase, and vice versa — `unlock()`
returns a specific error naming the mismatch.

Key material is held only as an unexported `[]byte` inside `*crypto.KEK` and
is explicitly zeroed (`crypto.Zero`) as soon as it is no longer needed —
after deriving/loading it into a `KEK`, after using a passphrase, after a
rewrap during rotation. Go cannot guarantee no copy of a byte slice ever
existed in memory (GC, escape analysis), but this removes the primary
buffer immediately rather than leaving it for GC.

### Keyring and rotation

`crypto.Keyring` can hold active and retired KEKs, which permits safe concurrent
reads during a rotation. `Service.RotateKEK` (`internal/core/admin.go`) rewraps
every **non-destroyed** secret version's `encrypted_dek` from the old KEK to the new one via
`crypto.RewrapDEK` — **without ever decrypting the value ciphertext itself**
— and updates each row's `kek_id`; destroyed versions already have their
ciphertext and DEK nulled. The CA keys are rewrapped in the same transaction.
No readable secret or CA row depends on the retired KEK after commit. This runs
inside one storage transaction (metadata swap + rewrap), so rotation is
crash-safe. For bound
secrets, rotation only touches the outer (KEK) layer; the inner
binding-key-derived layer is untouched and requires no client
participation.

## Filesystem output integrity

Path hardening applies to the primary SQLite database, backup and restore
destinations, generated KEK files, identity certificate/private-key bundles,
and import reports. Before creating or securing one of these files, KMS
resolves the destination's parent symlinks once and uses only the resulting
canonical path. Every directory in that canonical chain must be owned by root
or the service account and must not let another account replace its entries;
group- or other-writable POSIX directories are rejected unless sticky-directory
semantics protect entries. An existing database must additionally be an
owner-only, regular, current-user-owned, unchanged entry before it is handed to
SQLite; legacy broad permissions fail closed for explicit operator review.
This closes child-symlink and mutable-parent swaps, not merely
create-then-`chmod` exposure.

Private files are created exclusively and owner-only: `0600` files and `0700`
staging directories on POSIX, or a protected DACL granting full access only to
the current process user on Windows. Backup creation occurs inside such a
private staging directory and is restricted before publication. Identity
certificate output is intentionally public (`0644`); its paired private key is
owner-only, and both names are reserved before the one-time minting RPC. Import
reports are owner-only because non-dry-run reports contain one-time access
tokens. Backup and non-force restore publish complete staged files atomically
without replacing an entry that appeared concurrently; `restore --force` is
the explicit replacement exception.

The same parent-chain rules apply to credential files the CLI *reads*:
`--token-file`/`KMS_TOKEN_FILE` accepts only a regular, current-user-owned file with no
group or other access, and the opened inode is verified against the inspected
directory entry so a swap between the checks and the read is detected rather
than followed. The file is opened read-only and never modified, so a `0400`
credential on a read-only mount is accepted. Passing a token this way keeps it
out of `ps` output and `/proc/PID/cmdline`, which any local user can read.

Platform enforcement is deliberately specific:

- On macOS, every allow ACL entry anywhere in the canonical parent chain is
  rejected. Extended ACLs are removed from private files/directories through
  the already-open descriptor and verified absent before use.
- On Windows, the parent chain must be owned by the process user, Local System,
  or Builtin Administrators. A DACL is required; allow ACEs that give an
  untrusted SID delete, child-delete, ownership, DACL-control, or reparse-point
  retarget authority are rejected. Private output DACLs are protected from
  inheritance.
- On other supported POSIX systems, enforcement covers owner UID, mode bits,
  and sticky-directory semantics. It does **not** inspect or claim coverage of
  NFSv4 or other extended ACL entries; operators must ensure separately that
  those ACLs grant no broader path-mutation or file-access authority.

## Binding keys (opt-in inner wrapping)

A non-empty operator-supplied binding key adds an inner wrapping layer to one
secret version's DEK:

```
DEK
   | HKDF-SHA256(opaque binding-key bytes, fresh random 32-byte salt)
   | AES-256-GCM seal under the derived 256-bit key
   v
inner-wrapped DEK
   | AES-256-GCM seal under the version's KEK
   v
stored encrypted_dek
```

The binding key must be valid UTF-8 and contain 32 to 1024 bytes. It is otherwise
opaque: KMS does not normalize, trim, prefix-check, compare across aliases,
store, hash, fingerprint, or escrow it. Only the fresh per-version salt and
encrypted layers are persisted. Derived mutable key, DEK, and inner buffers
are zeroed promptly. Missing and incorrect credentials collapse to the same
sanitized boundary and no error or audit event echoes request material.

Contiguous bound-cohort discovery is capped at 128 versions and rejects a
larger cohort without returning a partial result. Its preview endpoint has a
process-local per-identity token bucket: burst 10, then 60 requests per hour.
Together with the 1024-byte credential ceiling, this bounds both one request's
key-derivation work and sustained probing by a delegated binding operator.

`bound` is immutable while a version is live. Bind,
unbind, and binding-key rotation clone the current version into one new
high-water current version and leave the source unchanged as `previous`. The
clone is fully decrypted and re-encrypted with a fresh DEK, nonce, ciphertext,
version-bound AAD, active KEK, and binding salt where applicable. Its plaintext,
content type, metadata, enabled/disabled state, and expiry
are preserved; creation identity and time are fresh. A required
`expected_current_version` guard makes concurrent current changes abort without
side effects.

Rotation changes only the new current version. Historical bound versions keep
their original key. Cohort membership remains useful for compromised-key purge:
it is proved only by opening adjacent bound versions with the supplied key and
stops at the first boundary; KMS stores no cohort identifier.

An administrator can preview and irreversibly purge the contiguous cohort for
a compromised key. Callers may replay the preview revision and exact
affected-version list as compare-and-swap guards; the CLI and console always
do so. Purge bypasses immutable-release deletion protection, leaves minimal
tombstones, and preserves labels. Ordinary success is not returned until
SQLite secure deletion and a truncating WAL checkpoint have removed the
payload from the active database artifacts. This cannot retract backups,
snapshots, copy-on-write layers, replicas, or raw-media remanence. The full
credential, cohort, API, and physical-erasure contract is in
[`binding-keys.md`](binding-keys.md).

The same administrator can separately preview and purge every non-destroyed
unbound version of one secret. The preview includes disabled, expired, and
cryptographically corrupt rows and is mandatory: the purge replays both the
global revision and exact sorted version set. Both purge kinds require
administrator status plus `secret:destroy`, checked before lookup. They erase
all cryptographic and descriptive payload fields, retain only minimal
tombstones and labels, do not auto-promote, and clear the current projection if
current is purged.

Each version is either bound or unbound. Changing encryption protection creates
a new version; existing versions retain their binding requirements. Secret
plaintext is never cached by SDK read caches.

## Token model

Identity bearer tokens are high-entropy random values minted by the
server and stored **only as a SHA-256 hash** (`crypto.GenerateToken`,
`crypto.TokenHash`) — the plaintext is shown to the caller exactly once at
creation/rotation time and is not retrievable again:

The public secret-write API is `PutSecretV03`. The legacy `PutSecret` RPC remains
rejection-only because older clients encode incompatible binding fields. Bound
reads require the corresponding `binding_key`, including administrator reveal.

Authentication failures are generic at the HTTP and gRPC boundaries regardless
of whether a presented token was malformed, unknown, or belonged to a disabled
identity. Presented-but-invalid tokens and failed mTLS mappings are audited as
`auth.failure` with the source IP and user agent, but never the attempted
credential. A request with no credential is rejected and rate-limited in the
same way, but does not create an `auth.failure` row. See
[below](#login-and-failed-authentication-rate-limiting).

### An admin token alone is not enough

While `security.admin_require_client_cert` is enforced — the **default** — an
admin-kind identity authenticates only by presenting **both** a valid
client certificate minted by the built-in CA **and** its bearer token on the
same request, on **both** the HTTP and gRPC listeners. Either credential
alone is refused with the same generic `unauthenticated` error as any other
bad credential. The rule is enforced in `internal/core`
(`ResolvePrincipal`/`admitAdmin`, `internal/core/auth_resolve.go`), not in a
transport, so there is no listener that can forget it.

The two credentials must name the **same** identity: a valid certificate
combined with a valid token belonging to a different identity is denied
outright rather than letting either credential win. The combined principal
carries `method: mtls` and retains the token, so a long-lived admin watch
stream re-checks the certificate *and* the token on every heartbeat — rotating
an admin's token or revoking its certificate closes the stream.

What this buys: a stolen admin token is useless without the certificate's
private key, and a stolen key file is useless without the token. The key
never travels in a request (only a signature over the TLS handshake does), so
it cannot leak from scrollback, a log, an environment file, or a phishing
page. Admin certificates are minted **only** by the offline CLI on the server
host ([below](#proof-of-identity-the-built-in-ca-and-mtls)), so a stolen
online admin credential cannot mint durable new admin credentials.

The requirement cannot be enforced when `security.tls_enabled` is false — no
certificate ever reaches the server — so `serve` relaxes it at startup with a
warning rather than failing validation, and admins log in with a token alone.
That includes running behind a TLS-terminating reverse proxy: the KMS then
sees plain HTTP and the proxy must enforce client certificates itself. See
[`operations.md`](operations.md#admin-credentials-and-browser-setup).

## Proof of identity: the built-in CA and mTLS

A bearer token scopes access but does not prove possession — anyone holding
the string is the identity. Machine clients can use KMS-issued certificates
or [external workload certificates](#external-workload-certificates).
Administrators present a built-in certificate in addition to their token.
In an mTLS-only namespace, a stolen
database or leaked bearer token does not let an attacker impersonate the
identity on the wire without its client private key.

**The CA.** `parameter-store init` generates the CA (`ca.Generate`) when it
creates the store, so every database has one from the moment it exists;
`serve` loads it after unseal, and still generates one on first start for a
database created before that behavior. The CA is
an **Ed25519** key pair and a long-lived (**10-year**),
self-signed CA certificate marked `IsCA` with **`MaxPathLenZero`**, so it can
sign leaf client certificates but no intermediates. It is not automatically
renewed, and the CLI currently has no dedicated CA-rotation command. It signs
**client certificates only** — the
server's own TLS serving certificate remains operator-provided.

**The CA private key is never at rest in plaintext.** It is stored in the
`ca_keys` table enveloped exactly like a secret version: its own DEK wraps the
PKCS#8 key material (`encrypted_key`), and that DEK is wrapped under the active
KEK (`encrypted_dek`, `kek_id`). KEK rotation rewraps the CA key's DEK
alongside every secret DEK, so rotation needs no
certificate reissue — the identity↔namespace binding lives in the database,
not in the cert. The plaintext signing key remains in server memory for the
process lifetime so it can issue certificates.

**Issued client certificates** (`ca.IssueClientCert`) are short-lived
leaves carrying the identity name in the CommonName **and** in a URI
SAN of the form `kms://identity/<name>`, marked `ExtKeyUsageClientAuth`. The
default TTL is **90 days** (`ca.DefaultCertTTL`), settable per issuance, and
`NotBefore` is backdated **5 minutes** (`clockSkew`) to tolerate small clock
differences. A **fresh key pair is generated per issuance and returned exactly
once** (PEM bundle); the CA never retains or stores a leaf private key, exactly
like the token model.

**Leaf key algorithms.** Client leaves are **Ed25519**, like the CA key.
**Admin leaves are ECDSA P-256** (`ca.KeyECDSAP256`): browser and OS keystores
have poor Ed25519 support, and an admin certificate has to be importable into
one. Either leaf is signed by the Ed25519 CA key, so both verify against the
same single built-in CA — nothing about the mapping, revocation, or
fingerprint binding below depends on the leaf's key type.

**Admin certificates are issued offline only.** `Service.IssueIdentityCertificate`
— the online path behind `admin identity issue-cert` and `POST
/api/v1/identities/issue-cert` — refuses an admin-kind target for
**every** caller, admins included (`403 permission_denied`, audited
`identity.cert.issue` deny with `reason: admin_target`, `channel: online`).
Creating an admin identity online with the `mtls` auth method is likewise
rejected (`400 invalid_argument`); admins created online get a token only. The
only way to mint an admin certificate is `parameter-store admin-cert issue
NAME --out DIR` on the server host, which opens SQLite directly and unseals
the master key (`Service.IssueLocalAdminCertificate`, reachable from no
transport). Minting an admin credential therefore requires host access, not
merely a live admin session, so a stolen admin token or session cannot bootstrap
durable new admin credentials. **Revoking** an admin certificate online stays
allowed — containment must not need host access.

**Mapping a built-in certificate to an identity is URI-SAN-only.**
`ca.IdentityFromCert` requires exactly one `kms://identity/<name>` URI SAN and
returns its `<name>`; the CommonName is cosmetic and is **never** used as a
fallback, so a certificate lacking the SAN (or carrying more than one) is
rejected. The authentication interceptor maps a TLS-verified peer certificate
through this SAN to a stored identity, then checks the certificate serial
against `identity_certs`: the serial must be present, and the SHA-256
fingerprint of the exact presented leaf DER must equal the fingerprint stored
at enrollment. The certificate must also be not revoked
(`revoked_at IS NULL`), not past `not_after`, and belong to an identity that
is not disabled. The result is an authenticated context carrying
`{identity, method: mtls, serial, fingerprint}`. Serial and SAN equality alone
are deliberately insufficient, so an additional trusted client CA cannot mint
a different leaf that impersonates an enrolled KMS certificate. Long-lived
ordinary and release watch streams re-check the same serial/fingerprint binding
on every heartbeat.

**Revocation is a database check, not CRL/OCSP.** Because the KMS is the only
relying party for these certificates, revocation is per-serial:
`RevokeIdentityCertificate(name, serial)` stamps `identity_certs.revoked_at`,
and disabling or revoking an identity invalidates **all** of its certificates
at once. The interceptor consults `identity_certs` directly in the database on
each new RPC; there is no CRL or OCSP machinery to distribute
or poll. An identity may hold several concurrently-valid certificates, which is
what makes zero-downtime certificate rollover (issue new, deploy, revoke old)
possible.

The built-in CA certificate is public: it is served unauthenticated (`GET
/api/v1/ca`) and shown by the CLI for inspection or out-of-band verification of
KMS-issued **client** certificates. It is not the SDK's server-trust root: the
server certificate is operator-provided and clients must trust its issuer
separately.

## External workload certificates

An operator can configure [external mTLS](external-mtls.md) on TLS listeners.
Each profile owns an explicit set of trust anchors. All verified paths must
agree on one profile, and one exact SPIFFE URI must select an enabled
`client` that an administrator has opted in. KMS trusts the issuer to
validate workload ownership of that URI. An issuer that can grant arbitrary
names could impersonate any eligible client mapped under its profile.

The leaf must be valid now, permit signing, explicitly include `clientAuth`
and have no CA signing privileges. It must contain exactly one canonical
SPIFFE URI SAN with a workload path. DNS names and subject fields grant no
identity. A `kms:` URI or a second URI fails verification. This uses
[SPIFFE IDs](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md)
with a KMS-specific X.509 profile. In particular, KMS accepts client-only
and dual-purpose certificates and requires explicit client usage even
though the [SVID specification](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)
permits omitting extended key usage.

The handshake selects the mapping revision. A live connection cannot switch
identities when a rule changes. KMS rechecks current identity eligibility,
path expiry, trust withdrawal and denials on each authenticated request and
at stream reauthorization. A supplied token must verify as the same identity.
A rejected external certificate cannot fall back to a token. External
certificates never satisfy the admin admission requirement. They produce no
`identity_certs` enrollment. Use a [profile denial](external-mtls.md#change-or-revoke-access)
to block a certificate, or remove the client's opt-in to block every external
mapping to it.

When [automatic trust updates](operations.md#automatic-external-trust-updates)
are enabled, KMS keeps the active snapshot until the entire replacement is
valid and audited. A rejected update also leaves prior grants in force.
Check the active revision and `last_reload_error` before relying on a
withdrawal. Disable the identity's external access directly for urgent
revocation. Startup and explicit `SIGHUP` still disable invalid profiles.

## Per-namespace authentication methods

Each namespace records which authentication methods admit a caller at all, in
`namespaces.allowed_auth_methods` (a JSON array of `"mtls"` and/or `"token"`).
**New namespaces default to `["mtls"]`** — the strongest posture — and adding
`"token"` is an explicit, audited namespace-settings change
(`admin:namespace:update`).

The method gate runs in `internal/core` **before authorization**, on every
namespaced operation — parameter reads included: if the caller's
authentication method is not in the target namespace's
`allowed_auth_methods`, the operation is refused with `PermissionDenied`
("namespace requires mtls") and audited, before any policy or implicit-grant
evaluation. The implicit home-namespace grant (below) sits *behind* this gate,
so a namespace-bound identity presenting a disallowed method still gets
nothing.

The gate applies to **client-kind** identities. **Admin-kind** identities are
the management plane and administer every namespace, so no per-namespace
method list applies to them; they are admitted by their own, stricter rule
instead. While `security.admin_require_client_cert` is enforced (the default)
an admin must present a built-in-CA client certificate **and** its bearer
token on every request — the [admin admission rule](#an-admin-token-alone-is-not-enough)
above, which the browser console satisfies with an imported certificate.
Standing outside the *method gate* does not waive auditing — every admin
action is audited exactly as before (see
[Audit guarantees](#audit-guarantees)).

Operations that legitimately span namespaces, including namespace listings
and delegated audit queries, apply the method gate and full policy decision to
each returned row. Ineligible rows are omitted rather than causing an entire
mixed-scope page to fail. Their continuation state is encrypted and bound to
the caller, authentication method, and query scope; each request scans a fixed
maximum number of storage batches, so filtering cannot turn one remote page
request into an unbounded database scan.

The cursor seal key is domain-separated from the active KEK. Replicas and
restarts using the same active KEK can therefore continue a page, while the
fixed-size padded envelope hides the length and contents of the underlying
storage cursor. A KEK rotation normally retires the old key from the next
process, so delegated page tokens minted before rotation are deliberately
rejected unless that retired key remains explicitly loaded; clients should
restart the listing from its first page after rotation.

### Immutable namespace-incarnation binding

An `env/app` pair is a reusable address, not a durable security identity. Each
namespace row has an immutable numeric ID for its incarnation. The method and
policy checks return that exact row, and `internal/core` accumulates its ID in
the request context (including every independently authorized namespace in a
cross-namespace operation). Namespaced storage work re-resolves the address
with the expected ID inside the same read or write transaction. If the row was
deleted, recreated, or rebound between authorization and use, the operation
fails with `Aborted` instead of acting on the replacement. Admin policy bypass
does not turn a stale bound incarnation into the new row.

Audit events are stamped directly with the already-authorized ID, never by a
post-operation name lookup. Standard and release watch registration requires a
positive ID, copies the retained registration state, and verifies that the row
still exists before admission. New `change_log` rows persist that ID; replay
and live delivery require an exact ID match. A legacy change row with ID `0`
cannot be attributed safely and forces a current snapshot rather than replay.
Heartbeat reauthorization checks the same binding—including for admins—so
deleting/recreating a namespace closes the stale stream. Release watches apply
the same rules to activation replay and live events.

## Login and failed-authentication rate limiting

The HTTP server throttles credential guessing with a per-IP token-bucket
limiter (`internal/ratelimit`, the same bounded limiter that backs the
[defaults verification budgets](#defaults-verification-oracle)), shared by
two call sites: every login attempt on `POST /api/v1/auth/login` that
carries a token, and every failed authentication of a *presented*
credential on any other endpoint (`serveAPI`,
`internal/server/httpserver/server.go`) — so an attacker can't dodge the
throttle by hitting arbitrary API paths with bad credentials instead of
the login endpoint. Each bucket allows a burst of 10 immediate attempts
and refills at 5 per minute; once exhausted, further attempts from that
key get `429 rate_limited` instead of being evaluated.

Only traffic that actually exercises a credential spends that budget. Three
gates run in front of it, in this order (`serveAPI` and `handleLogin`):

- **Same-origin gate.** Every route that spends an admission budget — login
  and every authenticated endpoint — is same-origin only. The console is
  served from the same origin and machine clients send no browser headers,
  so a request whose Fetch Metadata says another site started it
  (`Sec-Fetch-Site: cross-site` or `same-site`) is refused with
  `403 permission_denied` before the readiness check and before any bucket
  is touched. `same-origin` and `none` (a typed URL or bookmark) pass, and so
  does a request with no `Sec-Fetch-Site` at all — the CLI, the SDKs, curl
  and probes. For a browser without Fetch Metadata the `Origin` header is
  the fallback: an `Origin` naming a host other than the one the request
  addressed (the `Host` header, or the first `X-Forwarded-Host` once
  `security.trust_proxy_headers` is on), or the opaque `null`, is refused
  the same way. The unauthenticated, budget-free routes (`/api/v1/health`,
  `/api/v1/auth/connection`, `/api/v1/ca`) are not gated; CORS keeps their
  responses unreadable to another site as before. Without this gate a page
  anywhere on the web could make a victim's browser — or everyone behind
  the victim's NAT — fire credentialless requests at a known KMS address
  until the source IP's bucket was empty, even though every response is
  unreadable to it.
- **Login shape.** `POST /api/v1/auth/login` must be a POST with
  `Content-Type: application/json`; the wrong method (`405`) or content type
  (`415`) is refused without charging anything.
- **Admission class.** A request that presents no credential at all — no
  bearer token and no chain-verified client certificate, or a login whose
  body is malformed or has no token — has nothing to verify. It is charged
  to a separate per-IP *credentialless* class (burst 30, refilling 30 per
  minute, reported under the `http_credentialless` limiter label) instead
  of the verification budget, so a flood of requests with no usable
  credential can never exhaust the bucket that throttles guessing, and a
  drained verification bucket does not lock the credentialless class out
  either. A presented-but-invalid credential (`Authorization: Bearer bad`)
  is a verification failure and is charged as one.

An admin request refused for presenting only one of the two required
credentials (certificate or token, but not both) is a failed authentication
like any other: it returns the same generic `401 unauthenticated`, consumes a
token from the bucket, and is audited. An admin whose certificate has expired
or been revoked therefore burns through the burst quickly if a client keeps
retrying — expected, and the reason the `serve` startup log names admins with
no valid certificate.

The bucket key is the caller's IP as resolved by `clientIP` — the real TCP
peer address by default, or the first address in `X-Forwarded-For` if
`security.trust_proxy_headers` is enabled (see
[`operations.md`](operations.md#tls-and-mtls) for when that's safe to
turn on); the same setting makes the first `X-Forwarded-Host` the host a
browser `Origin` is compared against, for proxies that rewrite `Host`. It is resolved once per request and reused as the source IP on
every audit event the request produces (`auth.failure`, `authz.denial`,
`secret.read`, and so on — see [Audit guarantees](#audit-guarantees)
below), so the rate-limit key and the audited source IP are always
consistent with each other.

**The bucket map itself is bounded**, so a caller presenting an unbounded
set of distinct keys (e.g. a spoofed or rotating source IP once
`trust_proxy_headers` is on) cannot exhaust server memory: the map caps
at 65,536 tracked keys, and when full, idle buckets that have refilled
back to burst capacity are swept before a new key is admitted. If the map
is still full after sweeping — every tracked key is actively
throttled — the new event is refused outright rather than growing the map
without limit.

## Authorization: namespace-native RBAC with deny precedence

`internal/policy` implements policy evaluation; `internal/core` is the only
caller. A `Policy` binds a `subject` (an identity name, or `"*"` for every
non-admin client) to `allow` and `deny` rule lists. **Authorization is
namespace-level:** a grant is an operation on a whole namespace, and there is
no per-key scoping. Each rule is an `(operation, env, app)` tuple:

```json
{ "operation": "secret:read", "env": "prod", "app": "gradethis" }
```

- **Operation** patterns: an exact operation (`secret:read`), a category
  wildcard (`secret:*`, `parameter:*`, `configuration-release:*`, `admin:*`,
  matching even multi-segment admin ops), or the global wildcard `*`. The
  known operations are
  `parameter:{read,write,list,delete}`,
  `secret:{read,write,list,disable,destroy,promote,binding-manage}`,
  `configuration-release:{create,read,validate,activate,list,watch,verify-defaults}`, and
  `admin:{namespace:create,namespace:update,namespace:delete,identity:cert,policy:write,audit:read,key:rotate}`
  (`domain.Op*` constants).
- **`env` / `app`**: an exact label or `"*"` (`policy.labelMatches`). There is
  no `key` field — a grant that matches an operation on `(env, app)` covers
  **every** key in that namespace.

**Evaluation precedence** for a namespaced operation is
**deny > implicit home-namespace grant > explicit allow > default deny**
(`policy.Authorize`), evaluated against the target `NamespaceRef`:

1. If any `deny` rule across every policy bound to the subject matches
   `(operation, ns)` → **deny**, full stop.
2. Else if the **implicit home-namespace grant** applies → **allow**.
3. Else if any `allow` rule matches → **allow**.
4. Else → **deny**.

**The implicit home-namespace grant** (`policy.HasImplicitHomeGrant`, plan
§3/§6) is what makes "endpoint + credential and you're done" real: an identity
bound to a namespace may perform read/list operations **in its own namespace
with no policy rule at all**. The implicit set is exactly
`parameter:read`, `parameter:list`, `secret:read`, `secret:list`,
`configuration-release:read`, and `configuration-release:watch`; an ordinary
subscribe rides on the same grant (it is authorized once, as a namespace-level
`parameter:read`, when the stream registers). It applies **only** to the
caller's own namespace — access to any *other* namespace, and every write,
delete, disable, destroy, promote, and binding management, always requires an explicit `allow`
rule (itself namespace-level). `configuration-release:verify-defaults` is
likewise never implicit: the verification oracle is opt-in per identity even
in the home namespace. Deny rules still override the implicit grant
(step 1 precedes step 2), so a policy author can carve out a whole namespace —
but not a single key. `policy.Authorize` with a nil home namespace is the
rule-only form used where the implicit grant must not apply.

Admin identities (`Identity.Kind == "admin"`) bypass namespace method gates and
data-plane policy — they are the management plane — except the one place that
is cryptographically impossible regardless of privilege (revealing a bound
secret without its binding key). Their secret and administrative actions
still follow the normal audit guarantees.

**Delegating `admin:identity:cert` is delegating impersonation.** Whoever can
issue a certificate for a client can authenticate as that client. Limit
delegation to namespaces whose clients can safely share privileges.
Delegates can issue or revoke certificates only for clients in their own
home namespace. Issuance also requires the delegate to authenticate with
a local credential and the target to have external mTLS disabled. These
extra restrictions leave delegated revocation available. Only an admin
can add a local certificate to an external-enabled client. Admin certificates
remain restricted to the offline CLI.

**List authorization** is namespace-level, but operation checks still matter.
The caller first needs the relevant `*:list` grant (or the implicit home
grant). Parameter list results include values, so each item also requires
`parameter:read`; secret list results are metadata-only and accept
`secret:list` or `secret:read`. Because rules have no key field, that per-item
predicate is constant across a namespace: it can include every matching key or
none, never carve out individual keys. The `key_prefix` accepted by `List*` is
a convenience browsing filter — a plain `LIKE 'prefix%'` on the opaque key
string — never a security boundary.

Every authorization **denial** is audited (`authz.denial`) with the attempted
operation and the target `env`/`app`(`/key` for display). Policy rules are
normalized and validated at write time (`policy.ValidateRules`): unknown
operations are rejected, an empty `env`/`app` normalizes to `"*"`, and
non-`"*"` labels are validated by `internal/keyutil`.

## Configuration release security boundary

A configuration release is an immutable set of exact references and
non-sensitive metadata, not a capability. Permission to create, read,
validate, activate, list, or watch a release does **not** grant access to any
referenced parameter or secret. Both parameter and secret pins must belong to
the release's home namespace. Creation and validation independently authorize
resource reads; each SDK loader fetches pinned values through the existing
parameter and secret RPCs and their existing authorization and cryptographic
checks.

Secret entries capture only the exact version's resource identity, content
type, and non-sensitive metadata. The immutable live-version `bound` flag
is absent from release rows and digests; the exact version pin implicitly pins
that property. Secret plaintext, token hashes, and binding keys never enter
releases, watch events, validation
errors, diffs, acknowledgement diagnostics, logs, or metrics. Before a value
fetch, a loader obtains exact live metadata, verifies its identity/version/
state/expiry, then resolves binding keys independently by
alias. Missing credentials or failed resolution reject the entire candidate;
hot reload retains the last-known-good snapshot.

Every release entry also persists the immutable `resource_namespace_id` for
its home namespace. Release creation rechecks all namespace bindings in its
write transaction; activation joins the stored ID, textual address, resource
key, and exact version, so a delete/recreate at the same address cannot
retarget a pin. There is no legacy entry compatibility path in the greenfield
`0.3.x` database baseline.

The deterministic release digest covers an alias-sorted protobuf projection of
schema and resource pins, captured metadata, and parameter digests. It excludes
values, tokens, timestamps, creator identity, activation revision, and movable
labels. Parameters are not secret, but resolved parameter values are still
excluded from default snapshot formatting to avoid dumping a complete runtime
configuration. Secret values retain the SDK's redacting `Secret` type and
require explicit value access.

Current and previous releases are protected against parameter deletion,
secret deletion, and secret-version destruction in the same storage
transaction as the destructive operation. A conflict returns
`FAILED_PRECONDITION`, identifies the release/version/alias, and is audited.
This is referential integrity, not irrevocability: disabling a secret version
remains an emergency revocation mechanism, and a later validation/loading
attempt rejects an unreadable pin rather than revealing it.

Lifecycle rows are per process instance and state. `received` means the loader
finished resolution and snapshot construction; it is distinct from ordinary
namespace-stream transport acknowledgement. `prepared`, `applied`, and
`rejected` describe application lifecycle. Rejection diagnostics supplied by
applications are stored only as `[redacted]`; operators diagnose from the
bounded category. Connection state is stored separately, so registration does
not fabricate a lifecycle acknowledgement. An `applied` acknowledgement may
flag `applied_divergent` with a bounded `divergent_field_count`; the flag is
accepted only on the applied state and carries no values.

## Defaults verification oracle

`ConfigurationReleaseService.VerifyReleaseDefaults`
(`internal/core/release_verify.go`) lets a CI job or the managed Go binding
ask whether its source-owned defaults still equal what the active release
pins, without either side revealing a value. It is, by construction, a
one-bit-per-alias oracle over parameter contents, so it is hardened as one:

- **Value-free in both directions.** The request carries aliases, content
  types, and caller-computed SHA-256 digests; the response carries one
  bounded verdict per alias (`match`, `differs`, `missing_in_release`,
  `unknown_alias`, `secret_alias`, `unsupported_content_type`), counts, and
  `schema_matches`. The server never echoes a stored value, the release's
  parameter digest, or its own computed hash. Secret aliases are answered
  structurally as `secret_alias` before any secret storage is touched.
- **Canonical hashing.** Both sides hash with
  `configstore.ParameterHash`: for the `json` content type the document is
  parsed strictly and re-encoded compactly with sorted keys (number
  literals verbatim), so formatting differences do not register as drift;
  every other content type hashes the exact bytes. Digests must be exactly
  64 lowercase hex characters — uppercase is rejected rather than
  normalized. Hash and schema-digest comparisons use
  `crypto/subtle.ConstantTimeCompare`.
- **Explicit authorization.** The operation is
  `configuration-release:verify-defaults` on the release's namespace. It is
  deliberately absent from the implicit home-namespace grant, so even a
  namespace-bound identity needs an explicit allow rule. Input is validated
  before authorization, and denials are audited as `authz.denial` like any
  other operation.
- **Per-identity budgets, admins included.** Two token buckets keyed by
  identity name gate the call (`server.verify_defaults.*`, see
  [`operations.md`](operations.md#configuration)): a request bucket
  (`requests_per_hour` refill, `burst` capacity) checked before any storage
  access, and a mismatch bucket (`mismatch_budget_per_hour`) charged
  atomically with the number of non-`match` verdicts a response would
  contain. If the mismatch budget cannot cover the whole response the caller
  gets `RESOURCE_EXHAUSTED` (HTTP 429 `rate_limited`) and **no verdicts**, so
  a guessing attack cannot obtain partial answers. A refusal is not free:
  it drains both of the identity's buckets, because "more than my remaining
  budget differ" is itself an answer and would otherwise let a caller probe
  around the threshold at no cost. A `schema_sha256` that does not match is
  charged as one non-match for the same reason. Matching verdicts cost
  nothing, which keeps a healthy CI pipeline unthrottled while bounding what
  an attacker with a leaked verify-only credential can learn to roughly
  `mismatch_budget_per_hour` bits per hour (plus at most one request's
  worth of refill after each refusal). `mismatch_budget_per_hour` must be at
  least 300 so one maximal request (256 entries plus the schema bit) is
  always affordable from a full bucket. Both buckets are in-memory and
  process-local: each server instance enforces the budget independently and
  a restart resets it.
- **Home-namespace pins.** Both parameter and secret entries must belong to
  the release's own namespace. The verification oracle therefore needs only
  `configuration-release:verify-defaults` on that namespace; it never follows
  a cross-namespace release pin.
- **Upgrade note.** Existing allow rules for the category wildcard
  `configuration-release:*` (or the global `*`) cover the new operation
  automatically. Review identities holding those wildcards before upgrading
  if they should not be able to run the hash oracle; the implicit
  home-namespace grant is unaffected.
- **Counts-only audit.** Every call (allowed, budget-refused, or failing on a
  missing application/release) writes `configuration_release.verify_defaults`
  with `decision` `allow`/`deny`/`error` and metadata limited to
  `entry_count`, the per-verdict counts, `unverified_count`,
  `schema_matches`, and `limited`. Aliases, hashes, and the informational
  `profile` label are never audited.

Verify-only credentials should be minted as unbound token identities
(`admin identity create NAME --auth token` without `--namespace`) with a
single allow rule for the operation on the target namespace, and the target
namespace must permit token authentication; the
[operations recipe](operations.md#configuration-release-commands) shows the
exact commands.

## Namespace and key validation

Namespaces and keys are validated by `internal/keyutil` (the successor to the
old `internal/pathutil`) before any storage or authorization operation touches
them:

- **`env` / `app`** (`ValidateEnv` / `ValidateApp`): 1–64 characters of
  `[a-z0-9-]`, not starting or ending with `-`.
- **`key`** (`ValidateKey`): 1–256 characters total; `/`-separated segments of
  `[a-z0-9._-]`; no leading, trailing, empty, `.`, or `..` segment. The slash
  is validated only as a legal character — a key is an **opaque** string the
  server never splits into a hierarchy or otherwise interprets. `db/port` and
  `metrics/port` are two unrelated keys; there is no key hierarchy, no
  `MatchKey`, and no key-pattern authorization anywhere. List and audit APIs
  may apply the caller-requested literal `key_prefix` browsing filter; that
  prefix match is never an authorization boundary.

Because env, app, and key are explicit, validated fields on the wire — never a
single path string the server parses — the traversal and injection surface
that a path parser would expose does not exist: a caller cannot smuggle `..` or
an extra namespace segment through a key.

## Audit guarantees

Every secret read, secret reveal, secret/parameter write, version
promotion, disable, destroy, policy change, namespace change,
presented-but-invalid credential failure, authorization denial, KEK rotation,
schema registration, release create/validate/activate/rollback, CAS conflict,
release lifecycle acknowledgement, defaults verification (counts only), and
blocked release-reference destruction is audited
(`internal/core/*.go`, `Service.audit`/`auditRef`/`auditRefWithNamespaceID`/`auditStrict`/`deleteWithAudit`) into
`audit_events`. Audit records carry actor identity/kind, the resource's
`env`/`app`/`key`/version and immutable namespace-incarnation ID (denormalized
with no foreign key, so the history stays readable after a namespace is
deleted),
decision (`allow`/`deny`/`error`), source IP, user agent, request ID, and an
opaque `metadata_json` blob for operation-specific context — **never** secret
plaintext, never a token.
The core audit path receives the bound ID from the authorization context, so it
does not perform a racy post-operation lookup by `env/app`.
The recorded source IP is resolved the same way as the rate-limit key
above (real TCP peer address, or `X-Forwarded-For` only if
`security.trust_proxy_headers` is enabled) — see
[above](#login-and-failed-authentication-rate-limiting).

**`auth.failure` reasons.** The admin admission rule adds two, both in
`metadata_json`:

- `{"method": "<mtls|token>", "reason": "admin_client_cert_required"}` — an
  admin presented only a certificate or only a token while the requirement was
  enforced. The row *does* name the identity (`actor_identity`, `actor_type`):
  it was cryptographically proven by whichever credential was valid, and
  naming it is what makes "this admin is stuck without a certificate" visible
  in the audit log.
- `{"method": "mtls+token", "reason": "credential_mismatch"}` — a valid
  certificate and a valid token that name *different* identities. Neither is
  trusted, so the row carries actor type `unknown` and no identity.

For built-in credentials, KMS records a failed credential as `auth.failure`
**only when the request is refused**. When the caller presented two
credentials, one did not verify, and the other admitted it (a machine client
whose token was rotated but whose certificate is valid; a browser still
holding a revoked certificate while the requirement is relaxed), the request
succeeds and is recorded instead as one **`auth.credential_ignored`** row with
decision `allow`, naming the admitted identity, and metadata
`{"ignored": "<token|mtls>", "method": "<admitted method>"}`. A successful
request therefore never reads as a failed login in the audit log, while a
stale or revoked credential still leaves a trace an operator can act on.

**External mTLS requires auditing.** Registration and opt-in changes commit
with their audit record. Each new or resumed TLS connection requires one
durable `auth.success` row before its first successful external admission,
even if general auditing is off. Later requests still check current access.
KMS counts every refusal and rate-limits failure rows across both listeners.
A skipped or failed audit write never turns a refusal into a grant.
The [operator guide](external-mtls.md#audit-and-troubleshooting)
describes trust revisions, certificate fields and unverified TLS claims.

Certificate issuance is audited on both paths: the refused online attempt as
`identity.cert.issue` `deny` with `{"reason": "admin_target", "channel":
"online"}`, and the offline `admin-cert issue` as `identity.cert.issue`
`allow` with `{"serial": "...", "channel": "local"}` under actor identity
`cli`. As everywhere else, none of these rows carry credential material.

**Secret reads and binding management fail closed on audit failure.** For `secret.read` and
`secret.reveal` specifically, the audit event is written with
`Service.auditStrict` *before* the plaintext is returned to the caller; if
the audit write fails, the already-decrypted plaintext is explicitly zeroed
(`crypto.Zero`) and the call returns `domain.ErrFailedPrecondition`
("audit unavailable") instead of the secret. Most other audit call sites
(ordinary writes, denials, and non-destructive admin actions) use the non-strict `Service.audit`, which
logs a failure loudly but does not block the underlying operation — the
plan's requirement that "all secret reads are audited" (§28.9) is enforced
by refusing to serve the read rather than by hoping the write succeeds.

**Destructive mutations commit together with their audit row.** Parameter
delete, secret delete, secret-version destroy, namespace delete, policy
delete, and application delete all go through `Service.deleteWithAudit` →
`Store.DeleteWithAudit` (`internal/storage/destructive.go`), which applies
the removal and inserts its `allow` audit row in **one** storage
transaction. If the audit row cannot be persisted the removal rolls back and
the caller gets `domain.ErrFailedPrecondition` ("audit unavailable"): state,
revision, and change log are exactly as before, and watchers are not woken.
A destructive change therefore never succeeds without durable evidence of
who made it. Like the binding-management audits below, these rows are
mandatory even when general-purpose auditing is disabled.
Binding-cohort and unbound-version previews similarly persist a mandatory
sanitized allow audit before returning version data. Successful bind, unbind,
and binding-key rotate operations write a fixed sanitized allow audit inside
the same database transaction as the new version, revision, and change log; an audit insertion
failure rolls back the mutation. These binding-management guarantees remain
mandatory even when general-purpose auditing is disabled. Both purge paths use
the same transactional rule for their tombstones and remain administrator-only.
Audit writes also run with `context.WithoutCancel` plus a 5s timeout, so a
client disconnecting mid-request cannot suppress the record of what it did.

**Retention is off by default, and discarding history is a deliberate act.**
`audit.retain_duration` is `0`, which keeps every row forever: audit history is
evidence, and a service that quietly aged it out would decide an operator's
retention policy for them. Setting it above zero starts retirement, and every
start logs the resulting posture so the decision is visible in the boot log
rather than only in a config file. When `audit.archive_dir` is set, retirement
is archive-before-delete — the batch is written to a `0600` per-day JSON Lines
file and `fsync`ed before any of its rows are removed, so an unwritable archive
stalls pruning instead of destroying history — and that archive, not the
database, becomes the forensic record: it is the artifact an investigation
reads, so it belongs on storage with at least the database's protection and
backup coverage. Retiring rows **without** an archive (`audit.retain_duration`
alone, or `audit prune` without `--archive`) is not a tuning knob but a change
of posture: it permanently destroys the record of who read which secret, and
the CLI makes the operator retype the database path before it will do so. The
offline `parameter-store audit prune` and the server's background loop run the
identical code path, so both obey the same guarantee. See
[`operations.md`](operations.md#audit-retention-and-archive) for the runbook.

Admins can read deleted and legacy audit history. Delegated audit readers see
only rows whose complete namespace, immutable incarnation ID, current
authentication-method boundary, and current per-row policy decision all match.
Rows from deleted/recreated namespaces, legacy rows without an incarnation ID,
and malformed partial namespace rows fail closed. Only explicitly global event
classes (for example `auth.failure` and name-addressed policy/identity/key
operations) are eligible without a namespace.

## Redaction

Redaction is enforced by type, not by call-site discipline:

- The Go SDK's `Secret` and `SecretValue` types (`sdk/go/kmsclient`) always
  print `"[REDACTED]"` from `String`, `GoString`, `Format` (every `fmt`
  verb), and `MarshalJSON` — plaintext is reachable only via `Value()`/
  `StringValue()`. This makes accidental logging of a secret a type error
  you'd have to work around, not a mistake you can make by passing the
  wrong variable to `%v`.
- Go `ReleaseSnapshot` formatting and JSON marshaling contain only release
  identity and entry metadata; Python `ReleaseSnapshot` formatting similarly
  reports counts rather than resolved maps. Their nested secret values remain
  redacting `Secret` objects. Release/status metric types deliberately omit
  aliases, paths, diagnostics, values, and token material.
- Server-side, the JSON HTTP API's `SecretMetadata` shape
  (`docs/http-api.md`) never includes a value field at all — the only
  endpoint that can return plaintext is the admin-only `POST
  /api/v1/secrets/reveal`, which is explicitly audited per call.
- The frontend never renders a secret value outside the explicit reveal
  flow. For a bound version, the confirmation dialog requires that version's
  binding key. The administrator reveal path is audited,
  so the console does not solicit that token. The binding-key input is cleared
  as the request starts and is neither persisted nor included in UI
  notifications. The revealed value follows the same 30-second auto-forget
  behavior as a standard secret.
- HTTP request logging (`internal/server/httpserver/server.go`) deliberately
  omits headers, bodies, and the query string. Per-secret credentials live only
  in bounded request bodies, while resource identifiers (`env`/`app`/`key`)
  remain query parameters where required. Reverse proxies are outside this
  logging boundary and must still be configured not to record request bodies.

## What this does not protect against

The security boundary explicitly does not protect against:

- **A live, fully compromised KMS host.** If an attacker has code execution
  on the server process, they can read the unsealed KEK from memory,
  observe binding keys as they arrive on live requests, and decrypt
  anything the server itself is currently able to decrypt. Binding keys do
  not create a boundary against the process
  that holds the key material and sees the traffic.
- **A malicious or compromised administrator.** Admin identities are the
  management plane: they stand outside the per-namespace method gate and
  data-plane policy, and can reveal any unbound secret. They can also reveal
  a bound version if they obtain its binding key; every action is
  audited, which gives detection, not prevention. Requiring a client
  certificate alongside the identity token raises
  the bar for *stealing* an admin credential — the token alone is worthless,
  the key never travels in a request, and neither credential can mint a new
  admin certificate without host access — but an attacker who holds both, or
  who has the administrator's cooperation, has the full management plane.
  Containment is revocation: `admin-cert revoke` for the certificate,
  `rotate-admin` for the token, either of which takes effect on the next
  request and closes open watch streams within a heartbeat.
- **Loss of the master key**, which makes every secret version unrecoverable,
  or loss of a bound version's binding key, which makes that cryptographic
  cohort unrecoverable. Both are by design (no escrow); see
  [`operations.md`](operations.md#disaster-recovery) for what this means
  operationally.
- **This is not a replacement for a cloud KMS, HSM, or enterprise
  key-management system** in high-compliance environments; the
  local KEK provider is the only one implemented in v1.
- **Multi-tenant isolation beyond namespace authorization.** All tenants share
  one SQLite database and one master key; isolation is enforced by the
  namespace method gate and authorization policy, not by separate encryption
  domains per tenant.
- **Availability.** SQLite is embedded, single-writer, single-node storage;
  this is a security document, not an HA design, and the service makes no
  claims about surviving host failure without external backup (see
  [`operations.md`](operations.md)).

### Environment injection and generated files

`exec` and `env` reject a maintained set of known runtime-control names after
prefixing and binary encoding, case-insensitively. This includes dynamic loader,
shell, language-runtime, command-execution, and TLS-trust hooks. An
application-specific `--env-prefix` can produce allowed names;
`--allow-unsafe-env-names` explicitly permits trusted runtime configuration.
The override never disables credential scrubbing or output quoting. The policy
is not a complete boundary against application-specific hooks, and inherited
runtime settings and existing environment precedence remain unchanged.

Default dotenv output escapes shell substitutions and preserves supported
values literally through POSIX shells and systemd `EnvironmentFile=`. Multiline
values stay multiline; unsupported systemd characters fail before output.
Third-party dotenv parser compatibility is not guaranteed. See
[operations](operations.md#env-output) for the format contract and migration
changes. Re-evaluate security findings against the implemented policy and
reader tests; the denylist alone does not prove all environment-driven code
execution impossible.

The opt-in Linux reader test requires a working user systemd manager:
`KMS_TEST_SYSTEMD=1 go test ./internal/envinject -run TestWriteDotenvSystemd -count=1 -v`.
Once enabled, manager or reader failures fail the test rather than skipping it.
