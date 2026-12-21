import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import CopyButton from "@/components/CopyButton";
import { RefreshControl } from "@/components/RefreshControl";
import { Badge, Field, Input } from "@/components/ui";
import { AppSelect } from "@/components/ui/app-select";
import { api, isAbortError } from "@/lib/api";
import { displayNamespace, formatUnixMs } from "@/lib/format";
import { useLatestRequest } from "@/lib/hooks";
import type { ExternalMTLSStatus, Identity, NamespaceRef } from "@/lib/types";

/** Load only on the admin posture page or when reviewing a client's trust. */
export function useExternalMTLS(active: boolean) {
  const { begin, abort } = useLatestRequest();
  const [status, setStatus] = useState<ExternalMTLSStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const refresh = useCallback(async () => {
    const run = begin();
    setFailed(false);
    setStatus(null);
    try {
      const next = await api.externalMTLS({ signal: run.signal });
      if (run.current) setStatus(next);
    } catch (err) {
      if (run.current && !isAbortError(err)) setFailed(true);
    }
  }, [begin]);
  useEffect(() => {
    if (active) void refresh();
    else {
      abort();
      setStatus(null);
      setFailed(false);
    }
  }, [active, refresh, abort]);
  return { status, failed, refresh };
}

type Trust = ReturnType<typeof useExternalMTLS>;

/** The trust file describes permitted mappings, regardless of client opt-in. */
export function ExternalMappings({ trust, name }: { trust: Trust; name?: string }) {
  const { status, failed, refresh } = trust;
  const anchors = status?.anchors ?? [];
  const relevant = anchors.flatMap((anchor) => {
    const rules = (anchor.mappings ?? []).filter((rule) => !name || rule.identity === name);
    return name && !rules.length ? [] : [{ ...anchor, mappings: rules }];
  });
  const configured = relevant.some((anchor) => !anchor.error);
  return (
    <div className="grid min-w-0 gap-2 text-sm [overflow-wrap:anywhere]">
      <div className="row-wrap">
        {failed ? (
          <span className="text-destructive" role="alert">
            Could not check external mappings. Retry before granting access.
          </span>
        ) : status ? (
          <>
            {name ? (
              <Badge kind={configured ? "accent" : "warning"}>
                {configured ? "Configured" : "Pending mapping"}
              </Badge>
            ) : null}
            {status.revision ? (
              <span className="faint">
                Revision <code title={status.revision}>{status.revision.slice(0, 12)}</code>
              </span>
            ) : null}
          </>
        ) : (
          <span role="status">Checking external mappings…</span>
        )}
        {name || failed ? (
          <RefreshControl
            size="sm"
            label="Refresh mappings"
            loading={!status && !failed}
            onRefresh={() => void refresh()}
          />
        ) : null}
      </div>
      {status?.last_reload_error ? (
        <div className="warn-panel" role="alert">
          <strong>Automatic reload rejected.</strong> Active trust is unchanged.{" "}
          {status.last_reload_error}
        </div>
      ) : null}
      {status?.error && (name || !anchors.some((anchor) => anchor.error)) ? (
        <div className="danger-panel" role="alert">
          {status.error}
        </div>
      ) : null}
      {status && !status.error && !anchors.length ? (
        status.revision ? (
          <p>Trust file loaded with no workload CAs. External mTLS is inactive.</p>
        ) : (
          <p>
            No workload CAs configured. Set <code>security.external_mtls_file</code> on the KMS
            server to load a trust file.
          </p>
        )
      ) : null}
      {relevant.map((anchor) => (
        <div className="certificate-role" key={anchor.name}>
          <div className="row-wrap">
            <strong>{anchor.name}</strong>
            {anchor.error ? <Badge kind="danger">Disabled</Badge> : null}
          </div>
          {anchor.error ? <span role="alert">{anchor.error}</span> : null}
          {!anchor.error && !anchor.mappings.length ? <span>No mappings</span> : null}
          {anchor.mappings.map((rule) => (
            <div key={rule.uri}>
              <code>{rule.uri}</code> →{" "}
              {name ? (
                <strong>{rule.identity}</strong>
              ) : (
                <Link href={{ pathname: "/identities", query: { name: rule.identity } }}>
                  {rule.identity}
                </Link>
              )}
              {rule.last_success_unix_ms ? (
                <div>
                  Last successful connection {formatUnixMs(rule.last_success_unix_ms)}
                  {rule.last_serial ? (
                    <>
                      {" "}
                      · Serial <code>{rule.last_serial}</code>
                    </>
                  ) : null}
                </div>
              ) : (
                <div>No successful connection recorded for this mapping on this server.</div>
              )}
            </div>
          ))}
        </div>
      ))}
    </div>
  );
}

export function ExternalReview({
  trust,
  name,
  namespace,
}: {
  trust: Trust;
  name: string;
  namespace?: NamespaceRef | null;
}) {
  return (
    <>
      <p className="warn-panel mb-4">
        Enabling external mTLS lets every matching workload act as <code>{name}</code>.
        {namespace ? (
          <>
            {" "}
            This includes implicit read, list and subscribe access in{" "}
            <code>{displayNamespace(namespace)}</code>, subject to policy denies.
          </>
        ) : null}{" "}
        Review all mappings before granting access.
      </p>
      <ExternalMappings trust={trust} name={name} />
    </>
  );
}

// Give feedback on common mistakes before copying YAML. The server is the
// authority on the SPIFFE ID and the trust domain controlled by each issuer.
function uriProblem(uri: string): string | null {
  if (!uri) return null;
  if (
    uri.length > 2048 ||
    !/^spiffe:\/\/[a-z0-9._-]{1,255}(?:\/[a-zA-Z0-9._-]+)+$/.test(uri) ||
    uri.split("/").some((part) => part === "." || part === "..")
  ) {
    return "Use an exact SPIFFE URI with a lowercase trust domain and a path. Omit wildcards, escapes and query strings.";
  }
  return null;
}

const WHOAMI = `env -u KMS_TOKEN -u KMS_TOKEN_FILE parameter-store whoami \\
  --endpoint "$KMS_ENDPOINT" \\
  --ca /etc/kms/server-ca.crt \\
  --cert /var/run/secrets/spiffe.io/tls.crt \\
  --key /var/run/secrets/spiffe.io/tls.key`;

export function ExternalSetup({
  trust,
  identity,
  verify,
}: {
  trust: Trust;
  identity: Identity;
  verify: boolean;
}) {
  const [uri, setURI] = useState("");
  const [selected, setSelected] = useState("");
  const anchors = (trust.status?.anchors ?? []).filter((anchor) => !anchor.error);
  const anchor =
    anchors.find((a) => a.name === selected) ??
    (!selected && anchors.length === 1 ? anchors[0] : null);
  const existing = anchor?.mappings?.find((rule) => rule.uri === uri);
  const error =
    uriProblem(uri) ??
    (existing && existing.identity !== identity.name
      ? `This URI is already mapped to ${existing.identity} under ${anchor?.name}.`
      : null);
  const mapping =
    anchor && uri && !existing && !error
      ? `      # Add under mappings for ${anchor.name}\n      - uri: ${JSON.stringify(uri)}\n        identity: ${JSON.stringify(identity.name)}`
      : null;

  return (
    <>
      {!verify ? (
        <p className="mb-3 text-sm" role="status">
          External mTLS enabled. Use the workload’s own certificate and private key.
        </p>
      ) : null}
      <ExternalMappings trust={trust} name={identity.name} />
      {verify ? (
        <div className="mt-4 grid min-w-0 gap-3 text-sm [overflow-wrap:anywhere]">
          <p>
            Run this in the workload with <code>KMS_ENDPOINT</code> set. Adjust the mount paths. The
            server CA verifies KMS. The client certificate and private key stay in the pod.
          </p>
          <pre className="integration-code whitespace-pre-wrap [overflow-wrap:anywhere]">
            <code>{WHOAMI}</code>
          </pre>
          <div className="row-wrap">
            <CopyButton value={WHOAMI} label="Copy verification command" />
          </div>
          <p>
            Expect <code>{identity.name}</code> using <code>mtls</code>
            {identity.namespace ? (
              <>
                {" "}
                in <code>{displayNamespace(identity.namespace)}</code>
              </>
            ) : null}
            . Refresh mappings to see the latest serial. Check a permitted read and a forbidden
            operation. For refusals, inspect the{" "}
            <Link href="/audit?event_type=auth.failure">authentication audit</Link>.
          </p>
          <p className="faint">
            Reconnect the workload after changing a mapping or lifting a denial, even if the
            previous login failed. Enable automatic certificate reload in the workload SDK to pick
            up renewals. Otherwise, reload the certificate and key and reconnect before expiry.
          </p>
        </div>
      ) : (
        <div className="mt-4 min-w-0 [overflow-wrap:anywhere]">
          {anchors.length ? (
            <>
              <Field label="Workload CA">
                <AppSelect
                  value={anchor?.name ?? ""}
                  onValueChange={setSelected}
                  options={anchors.map((a) => ({ value: a.name, label: a.name }))}
                />
              </Field>
              <Field
                label="Certificate URI"
                hint="Copy the exact URI SAN from the workload certificate."
                error={error}
              >
                <Input
                  value={uri}
                  onChange={(e) => setURI(e.target.value)}
                  className="font-mono"
                  placeholder="spiffe://example.org/ns/billing/sa/api"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>
              {existing?.identity === identity.name ? (
                <p role="status">This URI already maps to this client. Continue to verification.</p>
              ) : null}
              {mapping ? (
                <>
                  <pre className="integration-code whitespace-pre-wrap [overflow-wrap:anywhere]">
                    <code>{mapping}</code>
                  </pre>
                  <div className="row-wrap mt-2">
                    <CopyButton value={mapping} label="Copy mapping" />
                  </div>
                </>
              ) : null}
            </>
          ) : trust.status ? (
            <p>
              Ask your deployment administrator to configure a trusted workload CA, then refresh
              mappings.
            </p>
          ) : null}
          <p className="faint mt-3 text-sm">
            Ask the deployment administrator to validate the changes with{" "}
            <code>parameter-store config validate</code> before publishing the trust file. With{" "}
            <code>security.external_mtls_watch</code> enabled, KMS automatically applies valid
            updates and keeps the previous trust if an update fails. Otherwise, reload with{" "}
            <code>SIGHUP</code>. A manual reload disables invalid profiles.
          </p>
          <p className="faint mt-2 text-sm">
            Only the server checks for conflicts with the built-in CA and verifies that all CA names
            fit in the TLS handshake. Refresh mappings to confirm the new revision and check for
            errors.
          </p>
        </div>
      )}
    </>
  );
}
