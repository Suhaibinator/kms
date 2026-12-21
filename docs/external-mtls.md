# Connect a Kubernetes workload with external mTLS

The `api` service account in the Kubernetes namespace `billing` can authenticate
as the KMS client `billing-api` in `prod/billing`. The deployment operator
trusts a dedicated CA and maps one exact URI. The KMS administrator opts the
client in. The pod needs its mounted certificate and key, plus the public CA
that verifies the **KMS server**. It needs no KMS token.

Start with an isolated pilot. For an existing installation, take a
[baseline 6 backup](migration.md#upgrade-to-baseline-6-for-external-mtls)
before upgrading. Keep a working built-in admin login available for recovery.

## Prepare the workload

Use [cert-manager's SPIFFE CSI driver and approver](https://cert-manager.io/docs/usage/csi-driver-spiffe/)
with a dedicated workload issuer and trust domain (here `example.org`).
The issuer controls who may claim a mapped name. Restrict who can run pods as
`billing/api`. Grant the service account permission to create
`certificaterequests.cert-manager.io` in `billing`. Ensure no other approval
or signing path can issue those names without checking the service account.
See [cert-manager's approval guidance](https://cert-manager.io/docs/usage/csi-driver-spiffe/#security-considerations).

In `billing`, provide a ConfigMap named `kms-server-ca` with key
`server-ca.crt` containing the public CA for `kms.internal`. Merge these
fields into the workload's pod spec. Keep the CSI volume private to the
container that uses it. For non-root containers, configure the
[driver's file group](https://cert-manager.io/docs/usage/csi-driver-spiffe/#fs-group)
to match the workload.

```yaml
serviceAccountName: api
volumes:
  - name: workload
    csi:
      driver: spiffe.csi.cert-manager.io
      readOnly: true
  - name: server-trust
    configMap:
      name: kms-server-ca
containers:
  - name: api
    volumeMounts:
      - name: workload
        mountPath: /var/run/secrets/spiffe.io
        readOnly: true
      - name: server-trust
        mountPath: /etc/kms
        readOnly: true
```

Check the public leaf from the pilot pod. For example, with OpenSSL available
inside the container, run the following command.

```sh
openssl x509 -in /var/run/secrets/spiffe.io/tls.crt -noout \
  -issuer -serial -dates -ext subjectAltName,extendedKeyUsage
```

Expect one URI, `spiffe://example.org/ns/billing/sa/api`, and explicit TLS
client authentication usage. Use ECDSA P-256 for the pilot. RSA and Ed25519
are supported too. Send the leaf followed by any issuing intermediates.
KMS must terminate the workload TLS connection. Use direct access or TLS
passthrough. Forwarding a certificate in an HTTP header cannot authenticate it.

## Register the KMS client

In the console, choose **Connect application → Authentication → External CA**.
Review the home namespace. An identity bound to it receives implicit read
and list permissions there, subject to explicit denies. The console can
prepare the mapping for the deployment owner.

Alternatively, use an admin shell with the usual
[admin credentials](operations.md#admin-credentials-and-browser-setup).
The following creates a pilot namespace and a new client. Skip namespace
creation if it already exists and allows `mtls`.

```sh
export KMS_ENDPOINT=kms.internal:8443
export KMS_CA_FILE=/etc/kms/server-ca.crt
export KMS_TOKEN_FILE=/secure/ops.token
export KMS_CLIENT_CERT_FILE=/secure/ops.crt
export KMS_CLIENT_KEY_FILE=/secure/ops.key
unset KMS_TOKEN
parameter-store admin namespace create --env prod --app billing --auth-methods mtls
parameter-store admin identity create billing-api --namespace prod/billing --auth external-mtls
```

`external-mtls` skips credential issuance. Omit `--out` and `--ttl`. For an
existing client, review all its grants and configured mappings first, then
run `parameter-store admin identity external-mtls billing-api enable`.
Existing local credentials stay valid. Admin identities cannot opt in.
Only an administrator can add a KMS-issued certificate to an opted-in
client. A client using external mTLS cannot issue KMS certificates, even
with a delegated `admin:identity:cert` grant.

## Load a trust profile

On the KMS host, set `security.external_mtls_file` to
`/etc/parameter-store/trust/workloads.yaml`. Keep `security.tls_enabled: true`
and your [existing serving certificate and key](operations.md#tls-and-mtls).
Equivalent path settings are `KMS_EXTERNAL_MTLS_FILE` and `--external-mtls-file`.
Leave `mtls_enabled` and `client_ca_file` unchanged. Neither is required.
Limit write access to deployment administrators for both the trust file and
its CA bundles.

Place the workload CA's public PEM root in `workload-roots.pem` beside
`workloads.yaml`. The latter contains one YAML document. Omit unused fields
and avoid nulls, aliases and merge keys. The YAML file and the combined
PEM bundles each have a 4 MiB limit.

```yaml
anchors:
  - name: cluster-prod
    roots_file: workload-roots.pem
    max_lifetime: 168h
    mappings:
      - uri: spiffe://example.org/ns/billing/sa/api
        identity: billing-api
```

- `name` identifies a profile. Use a unique, stable name and distinct CA
  keys for different profiles. Keep the built-in CA out of these bundles.
  Every trusted CA in one bundle can issue every name mapped by that profile.
- `roots_file` resolves relative to the trust file or accepts an absolute
  path. Use self-signed roots by default. Set `allow_intermediate_anchors: true`
  only to deliberately trust an intermediate as a validation endpoint.
- `max_lifetime` is an optional positive Go duration. The limit covers the
  whole leaf validity period, including any backdating.
- `mappings` matches exact, case-sensitive SPIFFE URIs. Each URI must be
  unique in its profile. KMS never creates missing identities automatically.

Publish file changes atomically and wait for any mounted volumes to update.
Run the offline check with the same settings as the server. It validates
the profiles, mappings, bundles and advertised names of the configured CAs.
Only the server can check for conflicts with its built-in CA and count that
CA toward the 60 KiB limit on encoded CA names. A conflict disables the
affected profile. Exceeding the combined limit disables external trust.

For a systemd deployment, run this on the host.

```sh
parameter-store config validate --config /etc/parameter-store/config.yaml &&
  systemctl reload parameter-store
```

For other deployments, send `SIGHUP` to the KMS process after validation.
Use `parameter-store config show` with the same config and environment to
check which source supplies each path. In the admin shell, run
`parameter-store admin external-mtls status` after each reload. Verify the
expected revision, profile and mapping, and resolve any reported errors
before switching workloads.

## Verify from the pilot pod

Use a separate shell inside the workload container with the CLI available.
Keep admin credentials out of the pod.

```sh
unset KMS_TOKEN KMS_TOKEN_FILE
export KMS_ENDPOINT=kms.internal:8443
export KMS_CA_FILE=/etc/kms/server-ca.crt
export KMS_CLIENT_CERT_FILE=/var/run/secrets/spiffe.io/tls.crt
export KMS_CLIENT_KEY_FILE=/var/run/secrets/spiffe.io/tls.key
parameter-store whoami
parameter-store list prod/billing
```

Expect `whoami` to report the following fields. The list should succeed,
even when empty, in a fresh namespace.

```text
name: billing-api
kind: client
namespace: prod/billing
auth_method: mtls
```

From the **same pod**, run `parameter-store admin external-mtls status`.
Expect `PermissionDenied` because this is a client. From the **admin shell**,
the same command should now show a successful authentication and the pilot
serial. Check the audit trail for the full fingerprint.

## Renew the workload certificate

CSI refreshes the mounted files. The SDK file helpers read them once.
When the pair changes, rebuild credentials and open a fresh channel before
the old leaf expires. A reconnect with cached credentials can keep presenting
the old leaf. Alternatively, roll the workload before expiry.

1. Read both files again. If they are temporarily mismatched, retry with
   backoff and alert before expiry. Keep the current client only while valid.
2. Create a replacement client and make a real RPC before switching traffic.
   Check the expected identity or a known non-sensitive read. Restore watches
   and reconcile state. For release consumers, respect session ownership when
   switching instances.
3. Drain and close the old client. Confirm a **new serial** in admin status
   or audit, then verify another read and stream update.

| SDK | Replace the client | Verify and retire |
|---|---|---|
| [Go](sdk-go.md) | Call `kmsclient.MTLSConfig(cert, key, ca)` again and pass its result to `kmsclient.NewClient`. | Read a known parameter through the replacement. Call `old.Close()`. |
| [Python](sdk-python.md) | Create a new `Client` or `AsyncClient` with `tls=mtls_from_files(cert, key, ca)`. | Call `who_am_i()` and close the old client with `close()`. Await both for async clients. |
| [TypeScript](sdk-typescript-api.md) | Call `createClient({ endpoint, credentials: mtlsFromFiles(cert, key, ca) })` again. | Await `whoAmI()`, then `old.close()`. |

The [Go renewal example](../examples/external-mtls/) demonstrates verifying
a new connection before retiring the old one. From the repository root with
the workload's files mounted, run it across a renewal.

```sh
go run ./examples/external-mtls --endpoint kms.internal:8443 --identity billing-api \
  --ca /etc/kms/server-ca.crt --cert /var/run/secrets/spiffe.io/tls.crt \
  --key /var/run/secrets/spiffe.io/tls.key
```

**Rotating a root CA** also requires a server reload. Publish old and new
roots together in the same profile, validate and reload. Renew every workload
and confirm the new root fingerprint in audit. Only then remove the old root,
validate and reload again. Confirm a client still using the retired root can
no longer authenticate. See [trust-manager's rollover guidance](https://cert-manager.io/docs/trust/trust-manager/#cert-manager-integration-intentionally-copying-ca-certificates).

## Change or revoke access

| Change | Established connections | New connections, including resumed TLS |
|---|---|---|
| Edit or remove a mapping | Keep their original identity while eligible | Apply the current mapping |
| Add a missing mapping, lift a denial or increase the lifetime limit | A refusal under the handshake rules persists until reconnect | Apply the updated rules |
| Remove client opt-in or disable the identity | Fail the next request or stream check | Refused |
| Deny a certificate or URI, withdraw a root or disable a profile | Fail the next request or stream check | Refused |

**Reconnect after fixing a refusal.** KMS selects rules during the TLS
handshake, even if the first request fails. Retrying an RPC on the same
gRPC channel or HTTP/2 connection can keep returning `Unauthenticated`.
Reopen the channel or connection and confirm the identity with `whoami`.

If the main configuration or serving keypair fails to reload, KMS still
reads the **previously active trust file path** with the last accepted TLS
material. Put emergency denials in that file and verify the active revision.

To revoke external access for a single client, run
`parameter-store admin identity external-mtls billing-api disable` as an
admin. To block a workload across renewals, add the following field under
its profile, alongside `mappings`. Validate and reload.

```yaml
deny:
  uris:
    - spiffe://example.org/ns/billing/sa/api
```

To deny only one certificate, use `deny.fingerprints` with a list of SHA-256
leaf fingerprints, or `deny.serials` with a list of pairs containing
`issuer_fingerprint` (the immediate issuing CA) and `serial`. Copy the
64-character hexadecimal fingerprints from a verified audit record. Quote
the serial as a positive hex string without a prefix, up to 40 digits.
Each selector is scoped to its profile. A single
match denies access. KMS does not fetch CRLs or OCSP responses.

## Audit and troubleshooting

In the admin shell, inspect recent results with these commands.

```sh
parameter-store audit list --event external_mtls.reload --since 1h --output json
parameter-store audit list --event auth.success --actor billing-api --since 1h --output json
parameter-store audit list --event auth.failure --since 1h --output json
```

Registration and opt-in changes are audited as `identity.write`. Reloads
record a system actor and the trust revision. Keep deployment records to
identify the person changing files. The first successful authentication on
each connection, including a resumed TLS session, requires a durable
`auth.success` record even with general auditing off. An audit outage
returns the same authentication error as a refusal. Existing authenticated
connections continue to check live access on each request. Operations with
their own audit requirements still enforce them.

KMS counts every rejected credential. It limits `auth.failure` writes for
TLS certificate verification and external authentication to 10 per minute
per source IP (burst 20) and 120 per minute per server (burst 40). Both
listeners share these budgets. Monitor
`kms_ratelimit_refusals_total{limiter="external_mtls_refusal_audit"}` for
suppressed rows and review [audit retention](operations.md#audit-retention-and-archive).

The last successful authentication shown in status resets on restart.
Check for the expected revision and any `error` fields in status even when
the command itself succeeds. If KMS cannot audit a trust update it disables
external trust. Restore audit storage, then validate and reload again.

| Symptom | What to check |
|---|---|
| TLS refusal | Check server name, server CA, workload chain and validity. A TLS verification failure has unverified claims and unknown identity and anchor. Some clients send no certificate if they cannot find a matching chain. |
| `Unauthenticated` | Compare the exact URI, anchor, lifetime, opt-in, deny rules and client status. Clear token settings. Inspect `auth.failure` for the reason. |
| `PermissionDenied` | Check namespace methods, policy and home namespace. An `auth.success` confirms identity only. |
| Profile error | Fix the indicated field or PEM file. An invalid name appears as `anchors[i]`. Duplicate names disable every profile with that name. Other independent profiles stay active. An unreadable or structurally invalid document disables all external access. Validate, reload and check status again. |

## Rollback

Remove the external file setting from the source that supplied it and
reload. If the path is pinned by flag or environment, publish `anchors: []`
at that path and reload. Check status, verify the workload is refused, and
confirm built-in clients and admin login still work. Remove opt-ins that
should stay disabled. For a binary downgrade, follow the
[database recovery steps](migration.md#upgrade-to-baseline-6-for-external-mtls).
