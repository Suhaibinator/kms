import { Check, Download, Eye, EyeOff, MoreHorizontal } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ActionMenu } from "@/components/applications/ActionMenu";
import {
  BulkActionBar,
  BulkDeleteDialog,
  SelectAllCell,
  SelectRowCell,
  useBulkSelection,
} from "@/components/BulkSelection";
import CopyButton from "@/components/CopyButton";
import {
  ExternalMappings,
  ExternalReview,
  ExternalSetup,
  useExternalMTLS,
} from "@/components/ExternalMTLS";
import { NamespaceIdent } from "@/components/Ident";
import { Icon } from "@/components/icons";
import { ConfirmDialog, Modal } from "@/components/Modal";
import NamespacePicker, { type NamespaceSelection } from "@/components/NamespacePicker";
import { SectionHeader } from "@/components/SectionHeader";
import {
  headerLabels,
  MobileListToolbar,
  SortHeaderRow,
  useSort,
} from "@/components/SortableTable";
import {
  Badge,
  Checkbox,
  EmptyState,
  Field,
  Input,
  PageHeader,
  Pagination,
  Spinner,
  TableSkeleton,
  TableSummary,
} from "@/components/ui";
import { AppSelect } from "@/components/ui/app-select";
import { Button, ButtonLink } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api, isAbortError } from "@/lib/api";
import { bulkSummary, runBulk } from "@/lib/bulk";
import { displayNamespace, formatRelative, formatUnixMs } from "@/lib/format";
import { useFocusFirstInvalid } from "@/lib/forms";
import {
  useCursorPagination,
  useFieldErrors,
  useLatestRequest,
  useNamespaces,
  useQueryParams,
} from "@/lib/hooks";
import {
  identityMethodAvailability,
  unavailableMethodReason,
  validCertCount,
} from "@/lib/identity-methods";
import { safeReturnTo } from "@/lib/returnTo";
import type { SortColumn } from "@/lib/sort";
import type { AuthMethod, CertBundle, Identity, IdentityCert, IdentityKind } from "@/lib/types";
import { useNow } from "@/lib/useNow";
import {
  firstError,
  MAX_IDENTITY_NAME_LENGTH,
  validateApp,
  validateEnv,
  validateIdentityName,
} from "@/lib/validation";
import { createStoredZip } from "@/lib/zip";

const DEFAULT_CERT_DAYS = 90;
const MAX_CERT_DAYS = 3650;
const NO_NS: NamespaceSelection = { env: "", app: "" };
/** Stands in for a bearer token until the user reveals it; never derived from the token. */
const MASKED_TOKEN = "•".repeat(24);
/** Enough of a certificate serial to match a row against the revoke confirmation. */
const SERIAL_PREVIEW_LENGTH = 12;

// Module scope so the sort controller's memos stay stable across renders.
const COLUMNS: ReadonlyArray<SortColumn<Identity>> = [
  { id: "name", label: "Name", value: (identity) => identity.name },
  { id: "kind", label: "Kind", value: (identity) => identity.kind },
  {
    id: "namespace",
    label: "Namespace",
    value: (identity) => (identity.namespace ? displayNamespace(identity.namespace) : null),
  },
  // A token badge and a cert count are two different things; neither orders the other.
  { id: "credentials", label: "Credentials" },
  { id: "status", label: "Status", value: (identity) => Boolean(identity.disabled) },
  { id: "created", label: "Created", value: (identity) => identity.created_at_unix_ms },
];

const PAGE_SORT_HINT = "Sorts the identities loaded on this page, not every identity.";

/** Named once: the header checkbox, the mobile toolbar and the skeleton that
 *  reserves that toolbar's row all have to say the same thing, and the
 *  skeleton's placeholder only wraps to the loaded number of lines if it does. */
const SELECT_ALL_LABEL = "Select all active identities on this page";

function shortSerial(serial: string): string {
  return serial.length > SERIAL_PREVIEW_LENGTH
    ? `${serial.slice(0, SERIAL_PREVIEW_LENGTH)}…`
    : serial;
}

/**
 * Validation message for a certificate lifetime typed in days. Anything that is
 * not a positive whole number would reach the server as a TTL of 0, which it
 * silently replaces with its own default.
 */
function certDaysError(raw: string): string | null {
  if (raw.trim() === "") return "Enter a certificate lifetime in days.";
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) return "Certificate lifetime must be a whole number of days.";
  if (n > MAX_CERT_DAYS) return `Certificate lifetime must be ${MAX_CERT_DAYS} days or fewer.`;
  return null;
}

function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

// Trigger a client-side download of text content (cert/key PEM bundles, tokens).
function downloadText(filename: string, content: string, type = "application/x-pem-file") {
  downloadBlob(filename, new Blob([content], { type }));
}

function certStatus(cert: IdentityCert): { kind: "success" | "warning" | "danger"; label: string } {
  if (cert.revoked_at_unix_ms > 0) return { kind: "danger", label: "revoked" };
  if (cert.not_after_unix_ms > 0 && cert.not_after_unix_ms < Date.now())
    return { kind: "warning", label: "expired" };
  return { kind: "success", label: "valid" };
}

interface Credentials {
  name: string;
  kind: IdentityKind;
  token?: string;
  cert?: CertBundle;
  namespace?: NamespaceSelection | null;
}

type IdentityMode = "application" | "unbound" | "admin";

const WIZARD_STEPS = ["Application", "Authentication", "Save credentials", "Integrate"];
const EXTERNAL_STEPS = ["Application", "Authentication", "Map certificate", "Verify"];

function WizardProgress({ current, external = false }: { current: number; external?: boolean }) {
  return (
    <ol className="wizard-steps" aria-label="Connect application progress">
      {(external ? EXTERNAL_STEPS : WIZARD_STEPS).map((label, index) => {
        const number = index + 1;
        const state = number < current ? "complete" : number === current ? "current" : "upcoming";
        return (
          <li
            key={label}
            className={`wizard-step wizard-step-${state}`}
            aria-current={number === current ? "step" : undefined}
          >
            <span className="wizard-step-number" aria-hidden>
              {number < current ? <Check size={16} strokeWidth={2.25} /> : number}
            </span>
            <span>{label}</span>
          </li>
        );
      })}
    </ol>
  );
}

function CertificateRoles({ compact = false }: { compact?: boolean }) {
  return (
    <section className={`certificate-map ${compact ? "certificate-map-compact" : ""}`}>
      <div className="certificate-map-heading">
        <h2>Three certificate roles</h2>
        <span className="faint text-sm">
          For mTLS, the application holds its own certificate and key. The operator manages trust
          roots separately.
        </span>
      </div>
      <div className="certificate-role-grid">
        <div className="certificate-role">
          <span className="certificate-role-label">Application holds</span>
          <strong>Per-application client certificate + key</strong>
          <span>
            KMS returns each new pair once. With an external CA, the workload supplies its own
            certificate and keeps the private key.
          </span>
        </div>
        <div className="certificate-role">
          <span className="certificate-role-label">KMS trusts</span>
          <strong>Built-in or external client CA</strong>
          <span>
            KMS verifies its own issued certificates. External certificates also need a configured
            CA, an exact URI mapping and an enabled client.
          </span>
        </div>
        <div className="certificate-role">
          <span className="certificate-role-label">Application trusts</span>
          <strong>KMS server CA bundle</strong>
          <span>
            The operator-provided <code>server-ca.crt</code> lets the application verify the KMS
            server certificate.
          </span>
        </div>
      </div>
    </section>
  );
}

function TokenCredentialRoles({ compact = false }: { compact?: boolean }) {
  return (
    <section className={`certificate-map ${compact ? "certificate-map-compact" : ""}`}>
      <div className="certificate-map-heading">
        <h2>Token and server trust</h2>
        <span className="faint text-sm">No client certificate or private key is issued.</span>
      </div>
      <div className="certificate-role-grid certificate-role-grid-token">
        <div className="certificate-role">
          <span className="certificate-role-label">Application sends</span>
          <strong>Bearer token</strong>
          <span>
            Store the one-time token in a secret manager and send it with each request. Anyone who
            obtains it can authenticate as this identity.
          </span>
        </div>
        <div className="certificate-role">
          <span className="certificate-role-label">Application trusts</span>
          <strong>KMS server CA bundle</strong>
          <span>
            The operator-provided <code>server-ca.crt</code> verifies the KMS server. The built-in
            client-issuing CA is not used in this token-only connection.
          </span>
        </div>
      </div>
    </section>
  );
}

export default function IdentitiesPage() {
  const toast = useToast();
  const { identity: viewer } = useAuth();
  const now = useNow();
  const sort = useSort<Identity>("/identities", COLUMNS);
  const {
    namespaces,
    loading: namespacesLoading,
    error: namespacesError,
    reload: reloadNamespaces,
  } = useNamespaces();
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  const { values: prefill, ready: prefillReady } = useQueryParams([
    "new",
    "env",
    "app",
    "name",
    "authMethod",
    "returnTo",
  ]);
  const scope = useMemo(
    () =>
      prefillReady && prefill.env && prefill.app ? { env: prefill.env, app: prefill.app } : null,
    [prefill.app, prefill.env, prefillReady],
  );
  const paging = useCursorPagination("identities");
  const { begin } = useLatestRequest();

  // Create form.
  const [createOpen, setCreateOpen] = useState(false);
  const [createStep, setCreateStep] = useState(1);
  const [name, setName] = useState("");
  const [identityMode, setIdentityMode] = useState<IdentityMode>("application");
  const [bindNs, setBindNs] = useState<NamespaceSelection>(NO_NS);
  const [localMethods, setLocalMethods] = useState<AuthMethod[]>(["mtls"]);
  const [external, setExternal] = useState(false);
  // Preserve local choices while external authentication suppresses issuance.
  const methods: AuthMethod[] = external ? [] : localMethods;
  const [externalTarget, setExternalTarget] = useState<Identity | null>(null);
  const [externalStep, setExternalStep] = useState<"manage" | "map" | "verify">("manage");
  const [confirmDisable, setConfirmDisable] = useState(false);
  const trust = useExternalMTLS(
    externalTarget !== null || (createOpen && createStep === 2 && external),
  );
  const [certDays, setCertDays] = useState(String(DEFAULT_CERT_DAYS));
  const [saving, setSaving] = useState(false);
  // The server's own verdict on the name (a duplicate), cleared on every edit.
  const [serverNameError, setServerNameError] = useState<string | null>(null);
  // What the binding was when the wizard opened, for the dirty check.
  const [openedBind, setOpenedBind] = useState<NamespaceSelection>(NO_NS);
  const wizardErrors = useFieldErrors<"name" | "bind" | "certDays">();
  const wizardFocus = useFocusFirstInvalid();
  const nameInputRef = useRef<HTMLInputElement>(null);

  // One-time credential display (from create or issue-cert).
  const [credentials, setCredentials] = useState<Credentials | null>(null);
  const [credentialReturnTo, setCredentialReturnTo] = useState<string | null>(null);

  // Manage-certs modal. The identity is snapshotted when the modal opens so a
  // reload that drops it from the current page (or fails) cannot close the
  // modal under the user; the live row is preferred whenever it is present.
  const [certsSnapshot, setCertsSnapshot] = useState<Identity | null>(null);
  const [issueDays, setIssueDays] = useState(String(DEFAULT_CERT_DAYS));
  const [issueBusy, setIssueBusy] = useState(false);
  const issueErrors = useFieldErrors<"days">();
  const issueFocus = useFocusFirstInvalid();
  const issueDaysRef = useRef<HTMLInputElement>(null);
  const [revokeCertTarget, setRevokeCertTarget] = useState<{
    name: string;
    serial: string;
    fingerprint: string;
  } | null>(null);
  const [revokeCertBusy, setRevokeCertBusy] = useState(false);

  const [rotateTarget, setRotateTarget] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Bulk revoke follows the row action: only an admin identity reaches this page
  // in the first place, and only an active identity has anything to revoke.
  const canBulkRevoke = viewer?.kind === "admin";
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkDone, setBulkDone] = useState(0);

  const [caBusy, setCaBusy] = useState(false);

  const { setNextToken } = paging;
  /** Resolves to the fetched page, or null when the load failed or was superseded. */
  const load = useCallback(
    async (token: string): Promise<Identity[] | null> => {
      const run = begin();
      setLoading(true);
      setLoadError(null);
      try {
        let list: Identity[] = [];
        let nextToken = scope ? undefined : token || undefined;
        if (scope) {
          const seen = new Set<string>();
          do {
            if (nextToken && seen.has(nextToken)) {
              throw new Error("Identity pagination repeated a page token.");
            }
            if (nextToken) seen.add(nextToken);
            const res = await api.listIdentities(200, nextToken, { signal: run.signal });
            list.push(...(res.identities ?? []));
            nextToken = res.next_page_token || undefined;
          } while (nextToken);
          list = list.filter(
            (identity) =>
              identity.namespace?.env === scope.env && identity.namespace?.app === scope.app,
          );
        } else {
          const res = await api.listIdentities(100, nextToken, { signal: run.signal });
          list = res.identities ?? [];
          nextToken = res.next_page_token || undefined;
        }
        if (!run.current) return null;
        setIdentities(list);
        setNextToken(scope ? "" : (nextToken ?? ""));
        return list;
      } catch (err) {
        if (run.current && !isAbortError(err)) {
          setLoadError(err);
          toast.error(err, "Failed to load identities");
        }
        return null;
      } finally {
        if (run.current) setLoading(false);
      }
    },
    [begin, scope, setNextToken, toast],
  );

  useEffect(() => {
    void load(paging.pageToken);
  }, [load, paging.pageToken]);

  const certsTarget = useMemo(
    () =>
      certsSnapshot
        ? (identities.find((id) => id.name === certsSnapshot.name) ?? certsSnapshot)
        : null,
    [identities, certsSnapshot],
  );
  const certIssueAvailability = certsTarget
    ? identityMethodAvailability(
        certsTarget,
        "mtls",
        namespaces,
        namespacesLoading,
        namespacesError,
      )
    : "unknown";
  const certIssueReason = unavailableMethodReason("mtls", certIssueAvailability);
  // Admin certificates are minted offline by `parameter-store admin-cert issue`,
  // which needs host access to the database and master key. The online API
  // refuses admin targets, so the console must not offer the form at all.
  const certsTargetIsAdmin = certsTarget?.kind === "admin";

  const selectedNamespace = useMemo(
    () => namespaces.find((ns) => ns.env === bindNs.env && ns.app === bindNs.app) ?? null,
    [bindNs, namespaces],
  );
  const allowedMethods = selectedNamespace?.allowed_auth_methods ?? [];
  const externalAllowed =
    identityMode === "unbound" ||
    (identityMode === "application" && allowedMethods.includes("mtls"));
  const incompatibleMethods = (external ? ["mtls" as const] : methods).filter(
    (method) => !allowedMethods.includes(method),
  );
  const authConflict =
    identityMode === "application" && selectedNamespace !== null && incompatibleMethods.length > 0;

  // The name is submitted trimmed, so validate what will actually be sent.
  // The binding only applies to a namespace-bound identity — admin and unbound
  // identities carry none, and an empty binding is legal for them.
  const nameProblem = validateIdentityName(name.trim());
  const bindProblem =
    identityMode === "application"
      ? !bindNs.env && !bindNs.app
        ? "Choose the namespace this application will use."
        : (firstError(validateEnv(bindNs.env), validateApp(bindNs.app)) ??
          (selectedNamespace ? null : "Choose an existing namespace."))
      : null;
  const methodsProblem = external
    ? !trust.status
      ? "Check the current external mappings before registering."
      : null
    : methods.length === 0
      ? "Select at least one credential method."
      : null;
  const certDaysProblem = methods.includes("mtls") ? certDaysError(certDays) : null;
  const nameError = wizardErrors.shown("name", nameProblem) ?? serverNameError;
  const bindError = wizardErrors.shown("bind", bindProblem);
  const certDaysShown = wizardErrors.shown("certDays", certDaysProblem);
  // Why Create is disabled, in the order the user would fix things.
  const createBlockedReason = saving
    ? null
    : (methodsProblem ??
      (authConflict
        ? "Deselect the methods this namespace rejects before creating credentials."
        : null) ??
      certDaysProblem ??
      nameProblem ??
      bindProblem);
  const defaultMethods: AuthMethod[] = identityMode === "admin" ? ["token"] : ["mtls"];
  const methodsChanged =
    methods.length !== defaultMethods.length ||
    methods.some((method) => !defaultMethods.includes(method));
  const wizardDirty =
    createOpen &&
    (name !== "" ||
      createStep === 2 ||
      identityMode !== "application" ||
      bindNs.env !== openedBind.env ||
      bindNs.app !== openedBind.app ||
      methodsChanged);

  const issueDaysProblem = certDaysError(issueDays);

  function openCreate(prefill?: NamespaceSelection, preferredMethod?: AuthMethod) {
    setName("");
    setServerNameError(null);
    setIdentityMode("application");
    setExternal(false);
    setBindNs(prefill ?? NO_NS);
    setOpenedBind(prefill ?? NO_NS);
    const namespace = namespaces.find((ns) => ns.env === prefill?.env && ns.app === prefill?.app);
    const accepted = namespace?.allowed_auth_methods ?? ["mtls", "token"];
    const method =
      preferredMethod && accepted.includes(preferredMethod)
        ? preferredMethod
        : accepted.includes("mtls")
          ? "mtls"
          : accepted[0];
    setLocalMethods(method ? [method] : []);
    setCertDays(String(DEFAULT_CERT_DAYS));
    wizardErrors.reset();
    setCreateStep(1);
    setCreateOpen(true);
  }

  // `?new=1&env=&app=` (the Connect SDK panel's "Create identity" link) opens
  // the create flow once with the namespace prefilled.
  const prefillConsumed = useRef(false);
  // biome-ignore lint/correctness/useExhaustiveDependencies: openCreate reads the listed namespaces and resets form state; consume each prefill once.
  useEffect(() => {
    if (!prefillReady || namespacesLoading || prefillConsumed.current || prefill.new !== "1")
      return;
    prefillConsumed.current = true;
    openCreate(
      { env: prefill.env ?? "", app: prefill.app ?? "" },
      prefill.authMethod === "mtls" || prefill.authMethod === "token"
        ? prefill.authMethod
        : undefined,
    );
  }, [prefillReady, prefill, namespacesLoading, namespaces]);

  // `?name=` (a subscriber row's identity link) marks that row and scrolls it
  // into view once the page holding it has loaded. The highlight stays while
  // the URL names the row, so a reload lands on the same spot.
  const linkedName = prefillReady ? prefill.name : null;
  const scrolledTo = useRef<string | null>(null);
  useEffect(() => {
    if (!linkedName || loading || scrolledTo.current === linkedName) return;
    const row = document.querySelector<HTMLElement>(
      `tr[data-identity="${CSS.escape(linkedName)}"]`,
    );
    if (!row) return;
    scrolledTo.current = linkedName;
    row.scrollIntoView?.({ block: "center" });
  }, [linkedName, loading]);

  function openCertificates(identity: Identity) {
    setIssueDays(String(DEFAULT_CERT_DAYS));
    issueErrors.reset();
    setCertsSnapshot(identity);
  }

  function changeIdentityMode(mode: IdentityMode) {
    setIdentityMode(mode);
    setExternal(false);
    setBindNs(NO_NS);
    setLocalMethods(mode === "admin" ? ["token"] : ["mtls"]);
  }

  function toggleMethod(method: AuthMethod, on: boolean) {
    // An admin never gets an mTLS credential from here: the API rejects it and
    // the checkbox is disabled. Ignore the toggle rather than build a payload
    // the server will refuse.
    if (identityMode === "admin" && method === "mtls") return;
    setExternal(false);
    const set = new Set(methods);
    if (on) set.add(method);
    else set.delete(method);
    setLocalMethods([...set]);
  }

  function continueToAuthentication() {
    // Every step-one problem is rendered inline next to its field; the namespace
    // loading/error states already disable the Continue button.
    wizardErrors.markAllTouched();
    if (nameProblem || bindProblem || serverNameError) {
      wizardFocus.requestFocus();
      return;
    }
    if (identityMode === "application" && (namespacesLoading || namespacesError)) return;
    setCreateStep(2);
  }

  async function onCreate() {
    if (saving) return;
    const n = name.trim();
    wizardErrors.markAllTouched();
    if (nameProblem || bindProblem) {
      setCreateStep(1);
      wizardFocus.requestFocus();
      return;
    }
    // Each of these is shown inline and disables the Create button.
    if (methodsProblem || authConflict || certDaysProblem) {
      wizardFocus.requestFocus();
      return;
    }
    const ttlSeconds = methods.includes("mtls") ? Number(certDays) * 86400 : 0;
    const namespace =
      identityMode === "application" && bindNs.env && bindNs.app
        ? { env: bindNs.env, app: bindNs.app }
        : null;

    setSaving(true);
    try {
      const res = await api.createIdentity({
        name: n,
        kind: identityMode === "admin" ? "admin" : "client",
        namespace,
        auth_methods: external ? ["external-mtls"] : methods,
        cert_ttl_seconds: ttlSeconds,
      });
      setCreateOpen(false);
      const destination =
        namespace &&
        namespace.env === prefill.env &&
        namespace.app === prefill.app &&
        prefill.new === "1"
          ? safeReturnTo(prefill.returnTo)
          : null;
      if (destination) {
        const target = new URL(destination, "https://console.invalid");
        const preferred = prefill.authMethod === "token" ? "token" : "mtls";
        target.searchParams.set(
          "authMethod",
          external ? "mtls" : methods.includes(preferred) ? preferred : methods[0],
        );
        setCredentialReturnTo(`${target.pathname}${target.search}${target.hash}`);
      } else {
        setCredentialReturnTo(null);
      }
      if (external) {
        setExternalTarget(res.identity);
        setExternalStep("map");
        return;
      }
      setCredentials({
        name: res.identity.name,
        kind: res.identity.kind,
        token: res.token,
        cert: res.cert,
        namespace,
      });
      toast.success(
        identityMode === "application"
          ? "Application identity created"
          : identityMode === "admin"
            ? "Administrator identity created"
            : "Unbound client identity created",
        "Save the credentials below.",
      );
    } catch (err) {
      if (err instanceof ApiError && err.code === "already_exists") {
        // The name lives on step 1: send the user back to the field, not to a toast.
        setServerNameError(`An identity named ${n} already exists.`);
        setCreateStep(1);
        wizardFocus.requestFocus();
      } else {
        toast.error(err, "Failed to create identity");
      }
    } finally {
      setSaving(false);
    }
  }

  async function changeExternalAccess(enabled: boolean) {
    if (externalTarget?.kind !== "client" || saving) return;
    setSaving(true);
    try {
      await api.setIdentityExternalMTLS(externalTarget.name, enabled);
      setConfirmDisable(false);
      if (enabled) {
        setExternalTarget({ ...externalTarget, external_mtls: true });
        setExternalStep("map");
      } else {
        setExternalTarget(null);
        toast.success("External mTLS disabled", externalTarget.name);
      }
      await load(paging.pageToken);
    } catch (err) {
      toast.error(err, "Could not update external mTLS");
    } finally {
      setSaving(false);
    }
  }

  async function onIssueCert() {
    if (!certsTarget) return;
    // The API refuses admin targets; the form is not rendered for them either.
    if (certsTarget.kind === "admin") return;
    if (certIssueAvailability !== "allowed") {
      toast.error(new Error(certIssueReason), "Certificate issuance unavailable");
      return;
    }
    issueErrors.markAllTouched();
    if (issueDaysProblem) {
      issueFocus.requestFocus();
      return;
    }
    const ttlSeconds = Number(issueDays) * 86400;
    setIssueBusy(true);
    try {
      const res = await api.issueCert(certsTarget.name, ttlSeconds);
      // Close the manage modal so the one-time bundle takes focus, then refresh.
      const { name, kind } = certsTarget;
      const namespace = certsTarget.namespace ?? null;
      setCertsSnapshot(null);
      setCredentials({ name, kind, cert: res.cert, namespace });
      toast.success("Certificate issued", "Save the PEM bundle below.");
      await load(paging.pageToken);
    } catch (err) {
      toast.error(err, "Failed to issue certificate");
    } finally {
      setIssueBusy(false);
    }
  }

  async function onRevokeCert() {
    if (!revokeCertTarget) return;
    setRevokeCertBusy(true);
    try {
      await api.revokeCert(revokeCertTarget.name, revokeCertTarget.serial);
      toast.success("Certificate revoked", revokeCertTarget.serial);
      setRevokeCertTarget(null);
      await load(paging.pageToken);
    } catch (err) {
      toast.error(err, "Failed to revoke certificate");
    } finally {
      setRevokeCertBusy(false);
    }
  }

  async function onRotate() {
    if (!rotateTarget) return;
    const target = identities.find((identity) => identity.name === rotateTarget);
    if (!target) return;
    const tokenAvailability = identityMethodAvailability(
      target,
      "token",
      namespaces,
      namespacesLoading,
      namespacesError,
    );
    if (tokenAvailability !== "allowed") {
      toast.error(
        new Error(unavailableMethodReason("token", tokenAvailability)),
        "Token rotation unavailable",
      );
      return;
    }
    setActionBusy(true);
    try {
      const res = await api.rotateIdentity(rotateTarget);
      const name = rotateTarget;
      const namespace = target?.namespace ?? null;
      const kind = target?.kind ?? "client";
      setRotateTarget(null);
      setCredentials({ name, kind, token: res.token, namespace });
      toast.success("Token rotated", "Save the new token below.");
    } catch (err) {
      toast.error(err, "Failed to rotate token");
    } finally {
      setActionBusy(false);
    }
  }

  async function onRevokeIdentity() {
    if (!revokeTarget) return;
    setActionBusy(true);
    try {
      await api.revokeIdentity(revokeTarget);
      toast.success("Identity revoked", revokeTarget);
      setRevokeTarget(null);
      // Revoking the last row on a later page would otherwise leave an empty page.
      const remaining = await load(paging.pageToken);
      if (remaining !== null && remaining.length === 0 && paging.hasPrevious) paging.previous();
    } catch (err) {
      toast.error(err, "Failed to revoke identity");
    } finally {
      setActionBusy(false);
    }
  }

  async function onBulkRevoke() {
    const targets = selection.selected;
    if (targets.length === 0) return;
    setBulkBusy(true);
    setBulkDone(0);
    try {
      // No bulk endpoint exists: this is the row's Revoke, once per identity.
      const result = await runBulk(targets, (name) => api.revokeIdentity(name), setBulkDone);
      const summary = bulkSummary(result, "Revoked", "identities");
      if (summary.ok) toast.success(summary.title, summary.detail);
      else toast.error(new Error(summary.detail), summary.title);
      setBulkOpen(false);
      selection.clear();
      const remaining = await load(paging.pageToken);
      if (remaining !== null && remaining.length === 0 && paging.hasPrevious) paging.previous();
    } finally {
      setBulkBusy(false);
    }
  }

  async function downloadCa() {
    setCaBusy(true);
    try {
      const res = await api.ca();
      downloadText("kms-client-ca.crt", res.cert_pem);
      toast.success(
        "Client-issuing CA exported",
        "This is for inspecting or verifying KMS-issued client certificates, not server trust.",
      );
    } catch (err) {
      toast.error(err, "Failed to fetch CA certificate");
    } finally {
      setCaBusy(false);
    }
  }

  async function closeCredentials() {
    setCredentials(null);
    setCredentialReturnTo(null);
    paging.reset();
    await load("");
  }

  function closeExternal() {
    setExternalTarget(null);
    setCredentialReturnTo(null);
    void load(paging.pageToken);
  }

  const externalReason = externalTarget
    ? unavailableMethodReason(
        "mtls",
        identityMethodAvailability(
          externalTarget,
          "mtls",
          namespaces,
          namespacesLoading,
          namespacesError,
        ),
      )
    : "";

  const sortedIdentities = sort.apply(identities);
  // A revoked identity has nothing left to revoke, so it is never selectable.
  const selection = useBulkSelection(
    canBulkRevoke ? identities.filter((row) => !row.disabled).map((row) => row.name) : [],
    paging.pageToken,
  );

  return (
    <>
      <PageHeader
        title="Identities"
        subtitle={
          scope
            ? `Showing identities bound to ${scope.env}/${scope.app}, including revoked identities.`
            : "Connect applications and manage the credentials they use to authenticate to KMS."
        }
        actions={<Button onClick={() => openCreate()}>Connect application</Button>}
      />

      <CertificateRoles />

      <div className="info-panel mb-4">
        An identity <strong>bound to a namespace</strong> may read, list, and subscribe within that
        namespace with no policy required — the credential <em>is</em> the app (the implicit
        home-namespace grant). Writes and any cross-namespace access still need an explicit policy.
        Client certificates prove possession; bearer tokens do not, so prefer mTLS-only namespaces.
      </div>

      <details className="advanced-panel mb-4">
        <summary>Advanced identity and CA tools</summary>
        <div className="advanced-panel-content">
          <div>
            <strong>Administrator and unbound identities</strong>
            <div className="faint text-sm">
              Open <em>Connect application</em>, then use Advanced identity type in the first step.
            </div>
          </div>
          <div className="advanced-ca-action">
            <div>
              <strong>Export client-issuing CA</strong>
              <div className="faint text-sm">
                For inspection or systems that validate KMS-issued <em>client</em> certificates. It
                is not <code>server-ca.crt</code> and applications must not use it to trust the KMS
                server.
              </div>
            </div>
            <Button variant="outline" onClick={() => void downloadCa()} loading={caBusy}>
              <Download size={16} aria-hidden />
              Export client-issuing CA
            </Button>
          </div>
        </div>
      </details>

      {loadError && !loading ? (
        <EmptyState
          icon={<Icon.identity size={20} />}
          title={scope ? "Could not locate bound identities" : "Could not load identities"}
          actions={<Button onClick={() => void load(paging.pageToken)}>Try again</Button>}
        >
          {scope
            ? `Retry the complete identity scan for ${scope.env}/${scope.app}.`
            : "Retry the identity list."}
        </EmptyState>
      ) : loading ? (
        <TableSkeleton
          headers={headerLabels(COLUMNS)}
          leading={canBulkRevoke ? 1 : 0}
          trailing={1}
          toolbar
          toolbarHint={PAGE_SORT_HINT}
          toolbarSelection={canBulkRevoke && SELECT_ALL_LABEL}
          summary
        />
      ) : identities.length === 0 ? (
        <EmptyState
          icon={<Icon.identity size={20} />}
          title={scope ? `No identities bound to ${scope.env}/${scope.app}` : "No identities yet"}
          actions={<Button onClick={() => openCreate()}>Connect application</Button>}
        >
          {scope
            ? "No active or revoked identity is currently bound to this namespace."
            : "Create an application identity and issue its first client certificate."}
        </EmptyState>
      ) : (
        <div className="table-wrap card-table">
          <MobileListToolbar
            controller={sort}
            selection={canBulkRevoke ? selection : undefined}
            selectionLabel={SELECT_ALL_LABEL}
            hint={PAGE_SORT_HINT}
          />
          <table className="data">
            <TableSummary
              shown={sortedIdentities.length}
              noun="identities"
              hint={sort.sort ? PAGE_SORT_HINT : undefined}
            />
            <thead>
              <SortHeaderRow
                controller={sort}
                hint={PAGE_SORT_HINT}
                before={
                  canBulkRevoke ? (
                    <SelectAllCell selection={selection} label={SELECT_ALL_LABEL} />
                  ) : null
                }
                after={<th />}
              />
            </thead>
            <tbody>
              {sortedIdentities.map((id) => {
                const certCount = validCertCount(id);
                const tokenAvailability = identityMethodAvailability(
                  id,
                  "token",
                  namespaces,
                  namespacesLoading,
                  namespacesError,
                );
                const tokenRotationReason = unavailableMethodReason("token", tokenAvailability);
                return (
                  <tr
                    key={id.name}
                    data-identity={id.name}
                    data-state={selection.has(id.name) ? "selected" : undefined}
                    aria-current={linkedName === id.name ? "true" : undefined}
                  >
                    {canBulkRevoke ? (
                      <SelectRowCell
                        selection={selection}
                        id={id.name}
                        label={`Select ${id.name}`}
                        disabled={id.disabled}
                      />
                    ) : null}
                    <td className="mono" data-label="Name">
                      {id.name}
                    </td>
                    <td data-label="Kind">
                      <Badge kind={id.kind === "admin" ? "accent" : "neutral"}>{id.kind}</Badge>
                    </td>
                    <td data-label="Namespace">
                      {id.namespace ? (
                        <NamespaceIdent ns={id.namespace} />
                      ) : (
                        <span className="faint">unbound</span>
                      )}
                    </td>
                    <td data-label="Credentials">
                      <div className="row-wrap">
                        {id.has_token ? <Badge kind="neutral">token</Badge> : null}
                        {id.external_mtls ? <Badge kind="accent">External CA</Badge> : null}
                        {certCount > 0 ? (
                          <Badge kind="accent">
                            {certCount} cert{certCount === 1 ? "" : "s"}
                          </Badge>
                        ) : null}
                        {!id.has_token && !id.external_mtls && certCount === 0 ? (
                          <span className="faint">—</span>
                        ) : null}
                      </div>
                    </td>
                    <td data-label="Status">
                      {id.disabled ? (
                        <Badge kind="danger">revoked</Badge>
                      ) : (
                        <Badge kind="success">active</Badge>
                      )}
                    </td>
                    <td className="nowrap" data-label="Created">
                      {formatUnixMs(id.created_at_unix_ms)}
                    </td>
                    <td data-label="Actions">
                      {/* One shape on every row. A token identity used to add a
                          third button to the cluster, so the list rippled
                          between 92.5px and 131px rows depending on whether the
                          identity had a token; the secondary and destructive
                          actions now sit behind the same kebab /parameters and
                          /namespaces already use for theirs. */}
                      <div className="row-actions">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={id.disabled}
                          onClick={() => openCertificates(id)}
                        >
                          Certificates
                        </Button>
                        <ActionMenu
                          trigger={
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-sm"
                              disabled={id.disabled}
                              aria-label={`More actions for ${id.name}`}
                            >
                              <MoreHorizontal size={15} aria-hidden />
                            </Button>
                          }
                          items={[
                            ...(viewer?.kind === "admin" && id.kind === "client"
                              ? [
                                  {
                                    key: "external",
                                    label: "External mTLS",
                                    onSelect: () => {
                                      setExternalTarget(id);
                                      setCredentialReturnTo(null);
                                      setExternalStep("manage");
                                    },
                                  },
                                ]
                              : []),
                            ...(id.has_token
                              ? [
                                  {
                                    key: "rotate",
                                    label:
                                      tokenAvailability === "allowed" ? (
                                        "Rotate token"
                                      ) : (
                                        <>
                                          <span>Rotate token</span>
                                          <span className="faint text-xs">
                                            Rotation unavailable: {tokenRotationReason}
                                          </span>
                                        </>
                                      ),
                                    disabled: tokenAvailability !== "allowed",
                                    onSelect: () => setRotateTarget(id.name),
                                  },
                                ]
                              : []),
                            {
                              key: "revoke",
                              label: "Revoke identity",
                              onSelect: () => setRevokeTarget(id.name),
                            },
                          ]}
                        />
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {canBulkRevoke ? (
        <BulkActionBar
          selection={selection}
          noun="identities"
          actionLabel="Revoke selected"
          busy={bulkBusy}
          onAction={() => setBulkOpen(true)}
        />
      ) : null}

      {!scope && !loadError ? (
        <Pagination
          hasNext={paging.hasNext}
          onNext={paging.next}
          hasPrevious={paging.hasPrevious}
          onPrevious={paging.previous}
          onReset={paging.reset}
          showReset={paging.hasPrevious}
          page={paging.page}
        />
      ) : null}

      <BulkDeleteDialog
        open={bulkOpen}
        names={selection.selected}
        noun="identities"
        verb="Revoke"
        verbing="Revoking"
        consequence="Their tokens and every certificate they hold stop working on the next RPC; open watch streams close on the next heartbeat."
        busy={bulkBusy}
        completed={bulkDone}
        onConfirm={() => void onBulkRevoke()}
        onCancel={() => setBulkOpen(false)}
      />

      {/* Connect application */}
      <Modal
        mobileFullScreen
        open={createOpen}
        wide
        wizard
        title={
          createStep === 1
            ? identityMode === "application"
              ? "Connect application — choose application"
              : "New identity — choose type"
            : identityMode === "application"
              ? "Connect application — authentication"
              : "New identity — authentication"
        }
        onClose={() => setCreateOpen(false)}
        dismissible={!saving}
        dirty={wizardDirty}
        initialFocus={nameInputRef}
        footer={(close) => (
          <>
            {createStep === 2 && createBlockedReason ? (
              <p className="footer-note" role="status">
                {createBlockedReason}
              </p>
            ) : null}
            <Button variant="outline" onClick={close} disabled={saving}>
              Cancel
            </Button>
            {createStep === 2 ? (
              <Button variant="outline" onClick={() => setCreateStep(1)} disabled={saving}>
                Back
              </Button>
            ) : null}
            {createStep === 1 ? (
              <Button
                onClick={continueToAuthentication}
                disabled={
                  identityMode === "application" && (namespacesLoading || Boolean(namespacesError))
                }
              >
                Continue to authentication
              </Button>
            ) : (
              <Button
                onClick={() => void onCreate()}
                disabled={createBlockedReason !== null}
                loading={saving}
              >
                {external
                  ? "Register client"
                  : identityMode === "application"
                    ? "Create application credentials"
                    : "Create identity credentials"}
              </Button>
            )}
          </>
        )}
      >
        <WizardProgress current={createStep} external={external} />
        <form
          ref={wizardFocus.formRef}
          onSubmit={(event) => {
            event.preventDefault();
            if (createStep === 1) continueToAuthentication();
            else void onCreate();
          }}
        >
          {createStep === 1 ? (
            <>
              <div className="wizard-intro">
                Choose the namespace this application belongs to. It receives implicit read, list,
                and subscribe access within that namespace.
              </div>
              <Field
                label="Application identity name"
                hint={`Unique name, e.g. gradethis-be · ${name.length}/${MAX_IDENTITY_NAME_LENGTH}`}
                error={nameError}
              >
                <Input
                  ref={nameInputRef}
                  className="font-mono"
                  value={name}
                  maxLength={MAX_IDENTITY_NAME_LENGTH}
                  onChange={(e) => {
                    setName(e.target.value);
                    setServerNameError(null);
                  }}
                  onBlur={() => wizardErrors.touch("name")}
                  placeholder="gradethis-be"
                  autoComplete="off"
                  spellCheck={false}
                />
              </Field>

              {identityMode === "application" ? (
                namespacesLoading ? (
                  <div className="info-panel loading-inline mb-4" role="status">
                    <Spinner />
                    Loading application namespaces…
                  </div>
                ) : namespacesError ? (
                  <div className="danger-panel namespace-load-error mb-4" role="alert">
                    <div>
                      <strong>Could not load application namespaces.</strong>
                      <div className="text-sm">
                        Retry the namespace list before connecting an application.
                      </div>
                    </div>
                    <Button variant="outline" size="sm" type="button" onClick={reloadNamespaces}>
                      Retry namespace list
                    </Button>
                  </div>
                ) : namespaces.length > 0 ? (
                  <>
                    <div className="form-row namespace-picker-row">
                      <NamespacePicker
                        namespaces={namespaces}
                        value={bindNs}
                        onChange={setBindNs}
                        envId="bind-env"
                        appId="bind-app"
                        appError={bindError && !bindNs.app ? bindError : null}
                        envError={bindError && bindNs.app ? bindError : null}
                        onBlur={() => wizardErrors.touch("bind")}
                      />
                    </div>
                    <p className="faint text-sm mb-4">
                      The credential will be bound to this exact environment/application pair.
                    </p>
                  </>
                ) : (
                  <div className="warn-panel mb-4">
                    No application namespaces are available.{" "}
                    <Link href="/applications">Create an application</Link> and add an environment
                    to it before connecting an application, or choose an advanced identity type
                    below.
                  </div>
                )
              ) : identityMode === "admin" ? (
                <div className="danger-panel mb-4">
                  Administrator identities are unbound and receive a bearer token with full admin
                  authority. Create one only for trusted operators or automation. When the server
                  requires admin client certificates, this identity cannot sign in until an operator
                  issues one offline.
                </div>
              ) : (
                <div className="warn-panel mb-4">
                  This client identity will be unbound. It receives no implicit namespace access;
                  every operation must be granted by an explicit policy.
                </div>
              )}

              <details className="advanced-panel advanced-panel-modal">
                <summary>Advanced identity type</summary>
                <div className="advanced-panel-content">
                  <Field
                    label="Identity type"
                    hint="Most applications should stay namespace-bound."
                  >
                    <AppSelect
                      value={identityMode}
                      onValueChange={(next) => changeIdentityMode(next as IdentityMode)}
                      options={[
                        {
                          value: "application",
                          label: "Namespace-bound application (recommended)",
                        },
                        { value: "unbound", label: "Unbound client / tooling" },
                        { value: "admin", label: "Administrator" },
                      ]}
                    />
                  </Field>
                </div>
              </details>
            </>
          ) : (
            <>
              <div className="wizard-selection-summary">
                <div>
                  <span className="faint text-sm">Identity</span>
                  <strong className="mono">{name.trim()}</strong>
                </div>
                <div>
                  <span className="faint text-sm">Namespace</span>
                  <strong className="mono">
                    {identityMode === "application"
                      ? `${bindNs.env}/${bindNs.app}`
                      : identityMode === "admin"
                        ? "administrator (unbound)"
                        : "unbound client"}
                  </strong>
                </div>
              </div>

              {selectedNamespace && identityMode === "application" ? (
                <div className="namespace-auth-summary">
                  <span>This namespace accepts:</span>
                  <div className="row-wrap">
                    {allowedMethods.includes("mtls") ? <Badge kind="accent">mTLS</Badge> : null}
                    {allowedMethods.includes("token") ? <Badge kind="neutral">token</Badge> : null}
                    {allowedMethods.length === 0 ? <Badge kind="danger">none</Badge> : null}
                  </div>
                </div>
              ) : null}

              <Field
                label="Credential method"
                error={methodsProblem}
                hint={
                  identityMode === "admin" ? (
                    <>
                      Administrators receive a bearer token here. Their client certificates are
                      issued offline with{" "}
                      <span className="mono">parameter-store admin-cert issue</span>, never through
                      the console or API.
                    </>
                  ) : (
                    "mTLS is recommended. Select token only when the target namespace explicitly permits it."
                  )
                }
              >
                <div
                  className={
                    methods.includes("mtls") ? "auth-choice auth-choice-recommended" : "auth-choice"
                  }
                >
                  <div className="checkbox-row">
                    <Checkbox
                      id="new-mtls"
                      checked={identityMode !== "admin" && methods.includes("mtls")}
                      disabled={saving || identityMode === "admin"}
                      onCheckedChange={(checked) => toggleMethod("mtls", checked)}
                    />
                    <label htmlFor="new-mtls">
                      <span className="auth-choice-title">
                        <strong>mTLS client certificate</strong>
                        {identityMode === "admin" ? (
                          <Badge kind="neutral">offline only</Badge>
                        ) : (
                          <Badge kind="success">recommended</Badge>
                        )}
                      </span>
                      <span className="faint text-sm">
                        Proof of possession: the application must hold both its certificate and
                        private key.
                      </span>
                    </label>
                  </div>
                </div>
                {viewer?.kind === "admin" && identityMode !== "admin" ? (
                  <div className={external ? "auth-choice auth-choice-recommended" : "auth-choice"}>
                    <div className="checkbox-row">
                      <Checkbox
                        id="new-external"
                        checked={external}
                        disabled={saving || (!externalAllowed && !external)}
                        onCheckedChange={setExternal}
                      />
                      <label htmlFor="new-external">
                        <strong>External CA</strong>
                        <span className="faint text-sm">
                          {externalAllowed
                            ? "Use a workload certificate from cert-manager or another configured CA. KMS issues no credentials. Uncheck to restore your previous choices."
                            : "The bound namespace must accept mTLS to use a workload certificate."}
                        </span>
                      </label>
                    </div>
                  </div>
                ) : null}
                <div className="auth-choice">
                  <div className="checkbox-row">
                    <Checkbox
                      id="new-token"
                      checked={methods.includes("token")}
                      disabled={saving || identityMode === "admin"}
                      onCheckedChange={(checked) => toggleMethod("token", checked)}
                    />
                    <label htmlFor="new-token">
                      <span className="auth-choice-title">
                        <strong>Bearer token</strong>
                        {identityMode === "admin" ? <Badge kind="warning">required</Badge> : null}
                      </span>
                      <span className="faint text-sm">
                        Anyone holding the token can use it; deploy it through a secret manager.
                      </span>
                    </label>
                  </div>
                </div>
              </Field>

              {authConflict ? (
                <div className="danger-panel mb-4" role="alert">
                  <strong>Every selected method must be accepted by this namespace.</strong>{" "}
                  Deselect {incompatibleMethods.join(" and ")} or update the namespace before
                  creating credentials. KMS will not issue credentials that this application cannot
                  use.
                </div>
              ) : null}

              {methods.includes("mtls") ? (
                <Field
                  label="Certificate lifetime (days)"
                  hint="90 days is the recommended starting point. Issue a replacement before expiry."
                  error={certDaysShown}
                >
                  <Input
                    type="number"
                    min={1}
                    max={MAX_CERT_DAYS}
                    step={1}
                    value={certDays}
                    onChange={(e) => setCertDays(e.target.value)}
                    onBlur={() => wizardErrors.touch("certDays")}
                  />
                </Field>
              ) : null}

              {external ? (
                <ExternalReview trust={trust} name={name.trim()} namespace={selectedNamespace} />
              ) : methods.includes("mtls") ? (
                <CertificateRoles compact />
              ) : (
                <TokenCredentialRoles compact />
              )}
            </>
          )}
        </form>
      </Modal>

      <Modal
        mobileFullScreen
        wide
        open={externalTarget !== null}
        title={`External mTLS — ${externalTarget?.name ?? ""}`}
        onClose={closeExternal}
        dismissible={!saving}
        footer={
          externalStep === "manage" ? (
            <>
              <Button variant="outline" onClick={closeExternal} disabled={saving}>
                Close
              </Button>
              {externalTarget?.external_mtls ? (
                <>
                  <Button variant="destructive" onClick={() => setConfirmDisable(true)}>
                    Disable external mTLS
                  </Button>
                  <Button onClick={() => setExternalStep("map")}>Map certificate</Button>
                </>
              ) : (
                <Button
                  disabled={!trust.status || Boolean(externalReason)}
                  loading={saving}
                  onClick={() => void changeExternalAccess(true)}
                >
                  Enable external mTLS
                </Button>
              )}
            </>
          ) : externalStep === "map" ? (
            <>
              <Button variant="outline" onClick={closeExternal}>
                Close
              </Button>
              <Button onClick={() => setExternalStep("verify")}>Verify connection</Button>
            </>
          ) : (
            <>
              <Button variant="outline" onClick={() => setExternalStep("map")}>
                Back
              </Button>
              {credentialReturnTo ? (
                <ButtonLink href={credentialReturnTo}>Continue connecting</ButtonLink>
              ) : (
                <Button onClick={closeExternal}>Done</Button>
              )}
            </>
          )
        }
      >
        {externalTarget ? (
          externalStep === "manage" ? (
            <>
              {externalReason ? (
                <div role="alert" className="warn-panel mb-4">
                  {externalReason}
                </div>
              ) : null}
              {externalTarget.external_mtls ? (
                <>
                  <p className="mb-4">
                    External mTLS is enabled. A trusted workload still needs a matching URI.
                    Existing KMS credentials remain unchanged.
                  </p>
                  <ExternalMappings trust={trust} name={externalTarget.name} />
                </>
              ) : (
                <ExternalReview
                  trust={trust}
                  name={externalTarget.name}
                  namespace={externalTarget.namespace}
                />
              )}
            </>
          ) : (
            <>
              <WizardProgress current={externalStep === "map" ? 3 : 4} external />
              <ExternalSetup
                trust={trust}
                identity={externalTarget}
                verify={externalStep === "verify"}
              />
            </>
          )
        ) : null}
      </Modal>
      <ConfirmDialog
        open={confirmDisable}
        title="Disable external mTLS?"
        danger
        message={
          <>
            External certificates for <code>{externalTarget?.name}</code> stop working on the next
            request. Streams close at their next authorization check. Existing tokens and KMS
            certificates stay valid.
          </>
        }
        confirmLabel="Disable external mTLS"
        busy={saving}
        onConfirm={() => void changeExternalAccess(false)}
        onCancel={() => setConfirmDisable(false)}
      />

      {/* One-time credentials */}
      <CredentialsModal
        key={credentials ? `${credentials.name}:${credentials.cert?.serial ?? "token"}` : "empty"}
        credentials={credentials}
        returnTo={credentialReturnTo}
        onClose={() => void closeCredentials()}
      />

      {/* Manage certificates */}
      <Modal
        mobileFullScreen
        // Stays open under the revoke confirmation (Base UI stacks portalled
        // dialogs in DOM order) so the user can see which row they are revoking.
        open={certsTarget !== null}
        wide
        // Deliberately not `wizard`. The issue form and the certificate list
        // render together rather than swapping, so measured at 1280 the dialog
        // is 587.83px empty and 594.67px with two certificates — never near the
        // 560px floor `wizard` would add, while its `modal-footer-steps` class
        // would put a two-row floor under a footer that only ever holds Close.
        title={certsTarget ? `Certificates — ${certsTarget.name}` : "Certificates"}
        onClose={() => setCertsSnapshot(null)}
        dismissible={!issueBusy}
        initialFocus={
          certIssueAvailability === "allowed" && !certsTargetIsAdmin ? issueDaysRef : undefined
        }
        footer={
          <Button variant="outline" onClick={() => setCertsSnapshot(null)} disabled={issueBusy}>
            Close
          </Button>
        }
      >
        {certsTarget ? (
          <>
            {certsTargetIsAdmin ? (
              <div className="info-panel mb-4" role="status">
                <strong>Admin certificates are issued offline:</strong>{" "}
                <span className="mono">parameter-store admin-cert issue NAME --out DIR</span>. The
                command needs host access to the database and master key, so it has no online
                equivalent. Existing certificates can still be revoked below.
              </div>
            ) : certIssueAvailability !== "allowed" ? (
              <div id="cert-issue-reason" className="danger-panel mb-4" role="alert">
                <strong>New certificate issuance is disabled.</strong> {certIssueReason} Update the
                bound namespace to accept mTLS before issuing another certificate. Existing
                certificates can still be inspected and revoked below.
              </div>
            ) : null}
            {certsTargetIsAdmin ? null : (
              <>
                {/* `.filters` is the app's label-above-control-beside-button row layout. */}
                <form
                  ref={issueFocus.formRef}
                  className="filters"
                  onSubmit={(event) => {
                    event.preventDefault();
                    void onIssueCert();
                  }}
                >
                  <Field
                    label="New cert lifetime (days)"
                    htmlFor="issue-days"
                    error={issueErrors.shown("days", issueDaysProblem)}
                  >
                    <Input
                      ref={issueDaysRef}
                      id="issue-days"
                      type="number"
                      min={1}
                      max={MAX_CERT_DAYS}
                      step={1}
                      disabled={certIssueAvailability !== "allowed"}
                      value={issueDays}
                      onChange={(e) => setIssueDays(e.target.value)}
                      onBlur={() => issueErrors.touch("days")}
                    />
                  </Field>
                  {/* A bad lifetime keeps the button live: the click reveals the message
                  next to the field instead of greying out silently. */}
                  <Button
                    type="submit"
                    disabled={certIssueAvailability !== "allowed"}
                    loading={issueBusy}
                    aria-describedby={
                      certIssueAvailability === "allowed" ? undefined : "cert-issue-reason"
                    }
                  >
                    Issue new certificate
                  </Button>
                </form>
                <div className="faint text-sm mb-4">
                  Issue a fresh certificate before an old one expires for zero-downtime rollover.
                  Multiple valid certificates can coexist.
                </div>
              </>
            )}

            {(certsTarget.certs ?? []).length === 0 ? (
              <EmptyState icon={<Icon.identity size={20} />} title="No certificates issued">
                {certsTarget.external_mtls
                  ? "External certificates are managed by the workload CA. Use More actions → External mTLS to review mappings."
                  : certsTargetIsAdmin
                    ? "Run the command above on the KMS host to issue one."
                    : "Issue one above to let this identity authenticate over mTLS."}
              </EmptyState>
            ) : (
              <div className="table-wrap card-table">
                <table className="data">
                  <thead>
                    <tr>
                      <th>Fingerprint</th>
                      <th>Serial</th>
                      <th>State</th>
                      <th>Expires</th>
                      <th>Issued</th>
                      {/* The cells carry `data-label="Actions"`, which the card
                          layout shows; the desktop table needs the same name,
                          unpainted. */}
                      <th>
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...(certsTarget.certs ?? [])]
                      .sort((a, b) => b.created_at_unix_ms - a.created_at_unix_ms)
                      .map((cert) => {
                        const status = certStatus(cert);
                        const revocable = status.label === "valid";
                        return (
                          <tr key={cert.serial}>
                            {/* A full SHA-256 fingerprint is an unbreakable
                                480px box that pushed this table ~540px past the
                                modal it lives in. The tooltip carries the whole
                                value; the revoke confirmation prints it in full. */}
                            <td
                              data-label="Fingerprint"
                              className="mono text-sm"
                              title={cert.fingerprint}
                            >
                              {shortSerial(cert.fingerprint)}
                            </td>
                            <td data-label="Serial" className="mono text-sm">
                              <span className="row-wrap">
                                <span title={cert.serial}>{shortSerial(cert.serial)}</span>
                                <CopyButton label="Copy serial" value={cert.serial} />
                              </span>
                            </td>
                            <td data-label="State">
                              <Badge kind={status.kind}>{status.label}</Badge>
                            </td>
                            {/* Relative, with the instant in `title`: two
                                absolute timestamps were 412px of an 860px
                                table inside a 678px dialog, which put the
                                Revoke button beyond a sideways scroll. */}
                            <td
                              data-label="Expires"
                              className="nowrap"
                              title={formatUnixMs(cert.not_after_unix_ms)}
                            >
                              {formatRelative(cert.not_after_unix_ms, now)}
                            </td>
                            <td
                              data-label="Issued"
                              className="nowrap"
                              title={formatUnixMs(cert.created_at_unix_ms)}
                            >
                              {formatRelative(cert.created_at_unix_ms, now)}
                            </td>
                            <td data-label="Actions">
                              {revocable ? (
                                <Button
                                  variant="destructive"
                                  size="sm"
                                  onClick={() =>
                                    setRevokeCertTarget({
                                      name: certsTarget.name,
                                      serial: cert.serial,
                                      fingerprint: cert.fingerprint,
                                    })
                                  }
                                >
                                  Revoke
                                </Button>
                              ) : null}
                            </td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : null}
      </Modal>

      <ConfirmDialog
        open={revokeCertTarget !== null}
        title="Revoke certificate?"
        danger
        message={
          <>
            Revoke certificate <span className="mono">{revokeCertTarget?.serial}</span> (fingerprint{" "}
            <span className="mono">{revokeCertTarget?.fingerprint}</span>) for{" "}
            <span className="mono">{revokeCertTarget?.name}</span>? It stops authenticating on the
            next RPC. Other certificates for this identity keep working.
          </>
        }
        confirmLabel="Revoke certificate"
        busy={revokeCertBusy}
        onConfirm={() => void onRevokeCert()}
        onCancel={() => setRevokeCertTarget(null)}
      />

      <ConfirmDialog
        open={rotateTarget !== null}
        title="Rotate token?"
        danger
        message={
          <>
            Rotating issues a new bearer token for <span className="mono">{rotateTarget}</span>. The
            old token fails new RPCs; an existing watch closes on its next heartbeat. Applications
            must be updated with the new token.
          </>
        }
        confirmLabel="Rotate token"
        busy={actionBusy}
        onConfirm={() => void onRotate()}
        onCancel={() => setRotateTarget(null)}
      />

      <ConfirmDialog
        open={revokeTarget !== null}
        title="Revoke identity?"
        danger
        message={
          <>
            Revoke <span className="mono">{revokeTarget}</span>? Its token and all of its
            certificates stop working on the next RPC; existing watch streams close on the next
            heartbeat.
          </>
        }
        confirmLabel="Revoke identity"
        requireText={revokeTarget ?? ""}
        busy={actionBusy}
        onConfirm={() => void onRevokeIdentity()}
        onCancel={() => setRevokeTarget(null)}
      />
    </>
  );
}

const SNIPPET_LANGUAGES = ["go", "python", "typescript"] as const;
type SnippetLanguage = (typeof SNIPPET_LANGUAGES)[number];

function integrationSnippets(credentials: Credentials): Record<SnippetLanguage, string> {
  const certFile = `${credentials.name}.crt`;
  const keyFile = `${credentials.name}.key`;
  const namespace = credentials.namespace
    ? `${credentials.namespace.env}/${credentials.namespace.app}`
    : "prod/app";
  const goNamespace = credentials.namespace
    ? `    Namespace: "${namespace}",`
    : `    Namespace: "${namespace}", // Required for relative keys on an unbound identity.`;
  const pythonNamespace = credentials.namespace
    ? `    namespace="${namespace}",`
    : `    namespace="${namespace}",  # Replace with the target for this unbound identity.`;
  const typescriptNamespace = credentials.namespace
    ? `  namespace: "${namespace}",`
    : `  namespace: "${namespace}", // Replace with the target for this unbound identity.`;

  if (credentials.cert) {
    return {
      go: `package main

import (
    "log"

    "github.com/Suhaibinator/kms/sdk/go/kmsclient"
)

func main() {
    client, err := kmsclient.NewClient(kmsclient.Config{
        Endpoint: "kms.internal:8443",
${goNamespace}
        TLS: kmsclient.MTLSFromFiles(
            "${certFile}",
            "${keyFile}",
            "server-ca.crt",
        ),
    })
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()
}`,
      python: `from kms_paramstore import Client, mtls_from_files

with Client(
    "kms.internal:8443",
${pythonNamespace}
    tls=mtls_from_files(
        "${certFile}",
        "${keyFile}",
        "server-ca.crt",
    ),
) as client:
    # Application work goes here.
    pass`,
      typescript: `import { createClient, mtlsFromFiles } from "@suhaibinator/kms";

const client = createClient({
  endpoint: "kms.internal:8443",
${typescriptNamespace}
  credentials: mtlsFromFiles(
    "${certFile}",
    "${keyFile}",
    "server-ca.crt",
  ),
});

try {
  // Application work goes here.
} finally {
  await client.close();
}`,
    };
  }

  return {
    go: `package main

import (
    "log"
    "os"

    "github.com/Suhaibinator/kms/sdk/go/kmsclient"
)

func main() {
    client, err := kmsclient.NewClient(kmsclient.Config{
        Endpoint: "kms.internal:8443",
${goNamespace}
        Token: os.Getenv("KMS_TOKEN"),
        TLS: kmsclient.TLSFromFiles("server-ca.crt"),
    })
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()
}`,
    python: `import os

from kms_paramstore import Client, tls_from_files

with Client(
    "kms.internal:8443",
${pythonNamespace}
    token=os.environ["KMS_TOKEN"],
    tls=tls_from_files("server-ca.crt"),
) as client:
    # Application work goes here.
    pass`,
    typescript: `import { createClient, tlsFromFiles } from "@suhaibinator/kms";

const client = createClient({
  endpoint: "kms.internal:8443",
${typescriptNamespace}
  token: process.env.KMS_TOKEN!,
  credentials: tlsFromFiles("server-ca.crt"),
});

try {
  // Application work goes here.
} finally {
  await client.close();
}`,
  };
}

function CredentialsModal({
  credentials,
  returnTo,
  onClose,
}: {
  credentials: Credentials | null;
  returnTo: string | null;
  onClose: () => void;
}) {
  const [stage, setStage] = useState<3 | 4>(3);
  const [language, setLanguage] = useState<SnippetLanguage>("go");
  // The token is masked until asked for, so a shared screen does not leak it.
  const [revealToken, setRevealToken] = useState(false);
  // Continue waits for an explicit acknowledgement: nothing here is retrievable later.
  const [stored, setStored] = useState(false);
  const storedId = useId();

  const snippets = credentials ? integrationSnippets(credentials) : null;

  function downloadBoth() {
    if (!credentials?.cert) return;
    const archive = createStoredZip([
      { name: `${credentials.name}.crt`, content: credentials.cert.cert_pem, mode: 0o644 },
      { name: `${credentials.name}.key`, content: credentials.cert.key_pem, mode: 0o600 },
    ]);
    downloadBlob(`${credentials.name}-mtls-credentials.zip`, archive);
  }

  return (
    <Modal
      mobileFullScreen
      open={credentials !== null}
      wide
      wizard
      dismissible={false}
      title={
        stage === 3
          ? "Save these credentials now"
          : credentials?.kind === "admin"
            ? "Use the administrator identity"
            : "Integrate the application"
      }
      onClose={onClose}
      footer={
        stage === 3 ? (
          <>
            {!stored ? (
              <p className="footer-note" role="status">
                Confirm the credentials are stored to continue.
              </p>
            ) : null}
            <Button onClick={() => setStage(4)} disabled={!stored}>
              I&apos;ve saved {credentials?.cert && credentials.token ? "them" : "it"} — continue
            </Button>
          </>
        ) : (
          <>
            <Button variant="outline" onClick={() => setStage(3)}>
              Back to credentials
            </Button>
            {returnTo && credentials?.namespace ? (
              <ButtonLink href={returnTo}>
                Continue connecting {displayNamespace(credentials.namespace)}
              </ButtonLink>
            ) : (
              <Button onClick={onClose}>Done</Button>
            )}
          </>
        )
      }
    >
      {credentials ? (
        <>
          <WizardProgress current={stage} />
          {stage === 3 ? (
            <>
              <div className="warn-panel mb-4">
                <strong>Shown once and never retrievable again.</strong> Store these credentials
                securely for <span className="mono">{credentials.name}</span> before continuing.
              </div>

              {credentials.cert ? (
                <>
                  <div className="credential-deployment mb-2">
                    <div>
                      <strong>Download and deploy the application credential pair</strong>
                      <div className="faint text-sm">
                        The ZIP contains <code>{credentials.name}.crt</code> and{" "}
                        <code>{credentials.name}.key</code>. Extract both into your workload&apos;s
                        secret store or read-only credential volume. Never commit the private key or
                        place it in a browser bundle.
                      </div>
                    </div>
                    <Button onClick={downloadBoth}>
                      <Download size={16} aria-hidden />
                      Download both (.zip)
                    </Button>
                  </div>
                  <div className="danger-panel mb-4">
                    <strong>The ZIP itself contains the private key.</strong> Your browser may save
                    the archive with default file permissions. Protect it immediately, extract it
                    only in a secure location, and delete the ZIP after secure deployment.
                  </div>
                </>
              ) : null}

              {credentials.token ? (
                <div className="mb-4">
                  <div className="field-label">Bearer token</div>
                  <div className="faint text-sm mb-2">
                    Store this as <code>KMS_TOKEN</code> in the workload&apos;s secret manager.
                    Never expose it to browser code or source control.
                  </div>
                  <div className="token-reveal" data-testid="token-value">
                    {revealToken ? credentials.token : MASKED_TOKEN}
                  </div>
                  <div className="row-wrap mt-2">
                    <Button
                      variant="outline"
                      size="sm"
                      aria-pressed={revealToken}
                      onClick={() => setRevealToken((current) => !current)}
                    >
                      {revealToken ? (
                        <EyeOff size={14} aria-hidden />
                      ) : (
                        <Eye size={14} aria-hidden />
                      )}
                      {revealToken ? "Hide token" : "Reveal token"}
                    </Button>
                    <CopyButton label="Copy token" value={() => credentials.token ?? ""} />
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        credentials.token &&
                        downloadText(`${credentials.name}.token`, credentials.token, "text/plain")
                      }
                    >
                      <Download size={14} aria-hidden />
                      Download .token
                    </Button>
                  </div>
                </div>
              ) : null}

              {credentials.cert ? (
                <div>
                  <div className="field-label">Per-application client certificate (PEM)</div>
                  <div className="faint text-sm mb-2">
                    Serial <span className="mono">{credentials.cert.serial}</span> · expires{" "}
                    {formatUnixMs(credentials.cert.not_after_unix_ms)}
                  </div>
                  <div className="token-reveal credential-pem">{credentials.cert.cert_pem}</div>
                  <div className="row-wrap mt-2 mb-4">
                    <CopyButton
                      label="Copy certificate"
                      value={() => credentials.cert?.cert_pem ?? ""}
                    />
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        credentials.cert &&
                        downloadText(`${credentials.name}.crt`, credentials.cert.cert_pem)
                      }
                    >
                      <Download size={14} aria-hidden />
                      Download .crt
                    </Button>
                  </div>

                  <div className="field-label">Per-application private key (PEM)</div>
                  <div className="danger-panel mb-2">
                    The private key is never stored server-side. If you lose it, revoke this
                    certificate and issue a new one.
                  </div>
                  <div className="token-reveal credential-pem">{credentials.cert.key_pem}</div>
                  <div className="row-wrap mt-2">
                    <CopyButton label="Copy key" value={() => credentials.cert?.key_pem ?? ""} />
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        credentials.cert &&
                        downloadText(`${credentials.name}.key`, credentials.cert.key_pem)
                      }
                    >
                      <Download size={14} aria-hidden />
                      Download .key
                    </Button>
                  </div>
                </div>
              ) : null}

              <div className="checkbox-row mt-4">
                <Checkbox
                  id={storedId}
                  checked={stored}
                  onCheckedChange={(checked) => setStored(checked === true)}
                />
                <label htmlFor={storedId}>
                  <strong>I have stored this credential securely</strong>
                  <span className="faint text-sm">
                    Nothing on this screen can be shown again after you continue.
                  </span>
                </label>
              </div>
            </>
          ) : (
            <>
              {credentials.cert ? <CertificateRoles compact /> : <TokenCredentialRoles compact />}

              <div className={credentials.cert ? "danger-panel mb-4" : "info-panel mb-4"}>
                <strong>You still need the KMS server CA.</strong> Obtain <code>server-ca.crt</code>{" "}
                from the operator who configured the KMS server certificate. The built-in
                client-issuing CA exported from this page is not server trust
                {credentials.cert ? "; it establishes trust in the opposite direction" : ""}.
              </div>

              {!credentials.namespace && credentials.kind === "client" ? (
                <div className="warn-panel mb-4">
                  <strong>An unbound client has no default namespace.</strong> The snippets below
                  use <code>prod/app</code> as an explicit placeholder; replace it with the target
                  namespace. Alternatively, use absolute keys such as <code>/prod/app/key</code>. A
                  policy grants authorization but does not tell an SDK where a relative key belongs.
                </div>
              ) : null}

              {snippets ? (
                <Tabs
                  className="integration-snippets gap-0"
                  value={language}
                  onValueChange={(value) => setLanguage(value as SnippetLanguage)}
                >
                  <SectionHeader
                    title="SDK configuration"
                    actions={
                      <CopyButton
                        label={`Copy ${language} snippet`}
                        value={() => snippets[language]}
                      />
                    }
                  />
                  <TabsList variant="line" aria-label="SDK language" className="mb-4">
                    {SNIPPET_LANGUAGES.map((item) => (
                      <TabsTrigger key={item} value={item} className="min-w-24 px-3 py-2">
                        {item === "go" ? "Go" : item === "python" ? "Python" : "TypeScript"}
                      </TabsTrigger>
                    ))}
                  </TabsList>
                  {SNIPPET_LANGUAGES.map((item) => (
                    <TabsContent key={item} value={item}>
                      <pre className="integration-code">
                        <code>{snippets[item]}</code>
                      </pre>
                    </TabsContent>
                  ))}
                </Tabs>
              ) : null}

              {credentials.kind === "admin" ? (
                <div className="info-panel">
                  <strong>No policy is required for an administrator identity.</strong> It already
                  has administrative authority across KMS. Protect this credential as a privileged
                  secret and use it only from trusted operator tooling. If the server requires admin
                  client certificates, this token alone will not sign in: an operator must also run{" "}
                  <span className="mono">
                    parameter-store admin-cert issue {credentials.name} --out DIR
                  </span>{" "}
                  on the KMS host.
                </div>
              ) : (
                <div className="policy-next-step">
                  <div>
                    <strong>
                      {credentials.namespace
                        ? "Reads work now; writes need a policy."
                        : "Choose a target namespace and grant it with a policy."}
                    </strong>
                    <div className="faint text-sm">
                      Create an allow policy with subject <code>{credentials.name}</code>.{" "}
                      {credentials.namespace ? (
                        <>
                          Grant the required write operations for{" "}
                          <code>{displayNamespace(credentials.namespace)}</code>.
                        </>
                      ) : (
                        <>
                          Grant the required operations for each target namespace. The SDK also
                          needs an explicit namespace or absolute key path.
                        </>
                      )}
                    </div>
                  </div>
                  <ButtonLink variant="outline" href="/policies">
                    Open policies
                  </ButtonLink>
                </div>
              )}
            </>
          )}
        </>
      ) : null}
    </Modal>
  );
}
