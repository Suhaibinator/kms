// Single source of truth for talking to the KMS HTTP API (docs/http-api.md).
// Everything goes through fetch; there is no server runtime.

import { readEventStream } from "./sse";
import type {
  ActivateReleaseResponse,
  ApiErrorEnvelope,
  Application,
  ApplicationContractField,
  ApplicationDashboard,
  ApplicationOverview,
  ApplicationWriteResult,
  AuditFilters,
  CaResponse,
  CloneEnvironmentRequest,
  CloneEnvironmentResponse,
  ConfigurationRelease,
  ConfigurationSchema,
  ConnectionResponse,
  CreateIdentityRequest,
  CreateIdentityResponse,
  CreateNamespaceRequest,
  CreateReleaseRequest,
  CreateSecretRequest,
  CreateSecretResponse,
  DefaultsApplyResponse,
  DefaultsArtifactBody,
  ExternalMTLSStatus,
  FleetOverview,
  HealthResponse,
  Identity,
  IssueCertResponse,
  KeysResponse,
  ListAuditResponse,
  ListIdentitiesResponse,
  ListNamespacesResponse,
  ListParametersResponse,
  ListPoliciesResponse,
  ListSecretsResponse,
  LoginResponse,
  Namespace,
  NamespaceRef,
  Parameter,
  ParameterMetadata,
  Policy,
  PostureFilters,
  PostureResponse,
  PromoteSecretResponse,
  PutParameterRequest,
  PutParameterResponse,
  ReleaseDiffResponse,
  ReleaseSubscriberState,
  ReleaseSummary,
  ReleaseValidationError,
  RevealSecretResponse,
  RevisionResponse,
  RollbackRequest,
  RollbackResponse,
  RotateIdentityResponse,
  SchemaMigrationRequest,
  SchemaMigrationResponse,
  SecretBindingCohortResponse,
  SecretMetadata,
  SecretVersionSetResponse,
  SecretVersionTransitionResponse,
  ShipRequest,
  ShipResult,
  SubscriberStreamSnapshot,
  SubscribersResponse,
  UpdateNamespaceRequest,
  ValidateReleaseResponse,
  WhoAmIResponse,
} from "./types";

const API_BASE = "/api/v1";
const TOKEN_KEY = "kms_token";
const IDENTITY_KEY = "kms_identity";
export const UNAUTHORIZED_EVENT = "kms:unauthorized";

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly validationErrors: ReleaseValidationError[];

  constructor(
    code: string,
    message: string,
    status: number,
    validationErrors: ReleaseValidationError[] = [],
  ) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
    this.validationErrors = validationErrors;
  }
}

export const SECRET_OPERATION_FAILED_MESSAGE = "Secret operation failed.";
export const SECRET_ALREADY_EXISTS_MESSAGE =
  "This secret already exists. Open it in the secret editor to create a new version.";
export const PURGE_CLEANUP_PENDING_MESSAGE =
  "secret purge committed; database artifact cleanup is pending";

/**
 * A purge transaction committed, but KMS could not yet prove that every
 * selected payload was removed from all live SQLite artifacts. No mutation
 * result accompanies this error; callers must not reuse the stale preview.
 */
export class PurgeCleanupPendingApiError extends ApiError {
  constructor() {
    super("purge_cleanup_pending", PURGE_CLEANUP_PENDING_MESSAGE, 503);
    this.name = "PurgeCleanupPendingApiError";
  }
}

// 409 arrives as code `already_exists` (see httpStatusToCode) whatever the
// server meant by it — a duplicate name or a compare-and-swap that lost. The
// status is the reliable signal, so ship/rollback/clone callers test this.
export function isConflict(err: unknown): boolean {
  return err instanceof ApiError && err.status === 409;
}

export function isSecretAlreadyExists(err: unknown): boolean {
  return err instanceof ApiError && err.status === 409 && err.code === "already_exists";
}

/**
 * True when the request never reached the server (network failure or client
 * timeout): `ApiError("unavailable", …, 0)`. Every in-flight call fails this
 * way at once when the connection drops, so callers collapse them.
 */
export function isUnreachableError(err: unknown): err is ApiError {
  return err instanceof ApiError && err.code === "unavailable" && err.status === 0;
}

// --- Token + cached identity (memory + sessionStorage) ---

let memToken: string | null = null;

export function setToken(token: string): void {
  memToken = token;
  try {
    sessionStorage.setItem(TOKEN_KEY, token);
    // A cached identity is valid only for the token that established it.
    sessionStorage.removeItem(IDENTITY_KEY);
  } catch {
    /* storage unavailable; memory copy still works for this tab */
  }
}

export function getToken(): string | null {
  if (memToken) return memToken;
  try {
    memToken = sessionStorage.getItem(TOKEN_KEY);
  } catch {
    memToken = null;
  }
  return memToken;
}

export function clearToken(): void {
  memToken = null;
  try {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(IDENTITY_KEY);
  } catch {
    /* ignore */
  }
}

/** Clear a rejected session only if it still owns the current request slot. */
function expireToken(requestToken: string | null): void {
  if (getToken() !== requestToken) return;
  clearToken();
  if (typeof window !== "undefined") {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
}

export function storeIdentity(identity: Identity): void {
  try {
    sessionStorage.setItem(IDENTITY_KEY, JSON.stringify({ token: getToken(), identity }));
  } catch {
    /* ignore */
  }
}

export function loadIdentity(): Identity | null {
  try {
    const raw = sessionStorage.getItem(IDENTITY_KEY);
    if (!raw) return null;
    const cached = JSON.parse(raw) as { token?: unknown; identity?: unknown };
    if (cached.token !== getToken() || !cached.identity) return null;
    return cached.identity as Identity;
  } catch {
    return null;
  }
}

function httpStatusToCode(status: number): string {
  switch (status) {
    case 400:
      return "invalid_argument";
    case 401:
      return "unauthenticated";
    case 403:
      return "permission_denied";
    case 404:
      return "not_found";
    case 409:
      return "already_exists";
    case 412:
      return "failed_precondition";
    case 503:
      return "unavailable";
    default:
      return "internal";
  }
}

export interface ApiRequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

interface FetchOptions extends ApiRequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  /** Opaque bytes which must be sent byte-for-byte instead of stringified. */
  rawBody?: DefaultsArtifactBody;
  auth?: boolean;
}

const DEFAULT_TIMEOUT_MS = 15_000;

export function isAbortError(error: unknown): boolean {
  return typeof DOMException !== "undefined" && error instanceof DOMException
    ? error.name === "AbortError"
    : error instanceof Error && error.name === "AbortError";
}

export async function apiFetch<T>(path: string, opts: FetchOptions = {}): Promise<T> {
  const {
    method = "GET",
    body,
    rawBody,
    auth = true,
    signal,
    timeoutMs = DEFAULT_TIMEOUT_MS,
  } = opts;
  const finalHeaders: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined || rawBody !== undefined)
    finalHeaders["Content-Type"] = "application/json";
  const requestToken = auth ? getToken() : null;
  if (requestToken) finalHeaders.Authorization = `Bearer ${requestToken}`;

  const controller = new AbortController();
  let timedOut = false;
  const abortFromCaller = () => controller.abort(signal?.reason);
  if (signal?.aborted) abortFromCaller();
  else signal?.addEventListener("abort", abortFromCaller, { once: true });
  const timeout =
    timeoutMs > 0
      ? globalThis.setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : undefined;

  let res: Response;
  let text: string;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method,
      headers: finalHeaders,
      body: rawBody ?? (body !== undefined ? JSON.stringify(body) : undefined),
      cache: "no-store",
      signal: controller.signal,
    });
    text = await res.text();
  } catch (err) {
    if (timedOut) {
      throw new ApiError("unavailable", "The server took too long to respond.", 0);
    }
    if (controller.signal.aborted) throw err;
    throw new ApiError("unavailable", "Could not reach the server. Check your connection.", 0);
  } finally {
    if (timeout !== undefined) globalThis.clearTimeout(timeout);
    signal?.removeEventListener("abort", abortFromCaller);
  }

  if (res.status === 401 && auth) {
    expireToken(requestToken);
  }

  let data: unknown = null;
  let parseFailed = false;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      // Keep `data` null so the !res.ok branch still falls back to the status code.
      parseFailed = true;
    }
  }

  if (!res.ok) {
    const env = data as ApiErrorEnvelope | null;
    let code = env?.error?.code ?? httpStatusToCode(res.status);
    // A 401 on an unauthenticated request (login) means "bad credentials", not
    // "your session ended" — the console has no session to lose at that point.
    if (res.status === 401 && !auth && code === "unauthenticated") {
      code = "invalid_credentials";
    }
    // `||`, not `??`: HTTP/2 always yields an empty statusText, and an envelope
    // may carry `message: ""`. Both must fall through to the next fallback.
    const message = env?.error?.message || res.statusText || "Request failed";
    const validationErrors = Array.isArray(env?.error?.validation_errors)
      ? env.error.validation_errors
      : [];
    throw new ApiError(code, message, res.status, validationErrors);
  }

  // A 2xx body we cannot read is a server/proxy problem (an HTML error page, a
  // truncated response); returning null would surface as a TypeError in the
  // caller, far from the cause. An empty body still resolves null, which the
  // Promise<void> endpoints depend on.
  if (parseFailed) {
    throw new ApiError(
      "internal",
      "The server returned a response the console could not read.",
      res.status,
    );
  }

  return data as T;
}

function safeSecretErrorCode(error: ApiError): string {
  switch (error.status) {
    case 0:
      return error.code === "unavailable" ? "unavailable" : "internal";
    case 400:
      return "invalid_argument";
    case 401:
      return "unauthenticated";
    case 403:
      return "permission_denied";
    case 404:
      return "not_found";
    case 409:
      return error.code === "aborted" ? "aborted" : "already_exists";
    case 412:
      return "failed_precondition";
    case 429:
      return "rate_limited";
    case 503:
      return "unavailable";
    default:
      return "internal";
  }
}

/**
 * Secret-bearing requests may contain plaintext or one or
 * two binding keys. Do not retain any remote diagnostic text or validation
 * payload: a buggy or hostile peer could reflect those request fields in its
 * error envelope. Only the structured HTTP status and a small allowlisted code
 * distinction survive.
 */
async function secretApiFetch<T>(
  path: string,
  opts: FetchOptions,
  recognizePurgeCleanupPending = false,
): Promise<T> {
  try {
    return await apiFetch<T>(path, opts);
  } catch (error) {
    // Preserve caller cancellation so stale page requests remain silent.
    if (isAbortError(error)) throw error;
    if (
      recognizePurgeCleanupPending &&
      error instanceof ApiError &&
      error.status === 503 &&
      error.code === "purge_cleanup_pending" &&
      error.message === PURGE_CLEANUP_PENDING_MESSAGE
    ) {
      throw new PurgeCleanupPendingApiError();
    }
    if (error instanceof ApiError) {
      throw new ApiError(safeSecretErrorCode(error), SECRET_OPERATION_FAILED_MESSAGE, error.status);
    }
    throw new ApiError("internal", SECRET_OPERATION_FAILED_MESSAGE, 0);
  }
}

function qs(params: Record<string, string | number | undefined | null>): string {
  const parts: string[] = [];
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    parts.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
  }
  return parts.length ? `?${parts.join("&")}` : "";
}

// A namespace + key address; the shape point ops and detail views pass around.
export interface ResourceRef {
  env: string;
  app: string;
  key: string;
}

/** Selectors for `api.releaseDiff`; `from`/`to` take a version or a track label. */
export interface ReleaseDiffQuery {
  env: string;
  app: string;
  name: string;
  schemaVersion: number;
  from: number | "current" | "previous";
  to: number | "current" | "previous";
  /** Cross-environment comparison: the `to` side lives in this environment (same app). */
  toEnv?: string;
  toSchemaVersion?: number;
  /** `false` returns the entry-only diff without parameter values. */
  values?: boolean;
}

export const api = {
  connection(request?: ApiRequestOptions): Promise<ConnectionResponse> {
    return apiFetch<ConnectionResponse>("/auth/connection", { ...request, auth: false });
  },

  // --- Auth & health ---
  login(token: string): Promise<LoginResponse> {
    return apiFetch<LoginResponse>("/auth/login", {
      method: "POST",
      body: { token },
      auth: false,
    });
  },
  health(request?: ApiRequestOptions): Promise<HealthResponse> {
    return apiFetch<HealthResponse>("/health", { ...request, auth: false });
  },
  whoami(request?: ApiRequestOptions): Promise<WhoAmIResponse> {
    return apiFetch<WhoAmIResponse>("/whoami", request);
  },
  // Public: the built-in client CA, for validating KMS-issued client certs.
  ca(request?: ApiRequestOptions): Promise<CaResponse> {
    return apiFetch<CaResponse>("/ca", { ...request, auth: false });
  },

  // --- Applications ---
  listApplications(
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
    archived?: "exclude" | "include" | "only",
  ): Promise<{ applications: Application[]; next_page_token: string }> {
    return apiFetch(
      `/applications${qs({ page_size: pageSize, page_token: pageToken, archived })}`,
      request,
    );
  },
  createApplication(req: {
    name: string;
    description: string;
    release_name: string;
    schema_version: number;
    contract: ApplicationContractField[];
    schema?: { schema_json: string; metadata_json?: string };
  }): Promise<{ application: Application; schema?: ConfigurationSchema }> {
    return apiFetch("/applications", { method: "POST", body: req });
  },
  updateApplication(req: {
    name: string;
    description: string;
    release_name: string;
    schema_version: number;
    contract: ApplicationContractField[];
  }): Promise<{ application: Application }> {
    return apiFetch("/applications", { method: "PATCH", body: req });
  },
  applicationDashboard(name: string, request?: ApiRequestOptions): Promise<ApplicationDashboard> {
    return apiFetch(`/applications/dashboard${qs({ name })}`, request);
  },
  getApplication(name: string, request?: ApiRequestOptions): Promise<{ application: Application }> {
    return apiFetch(`/applications/get${qs({ name })}`, request);
  },
  archiveApplication(name: string): Promise<{ application: Application }> {
    return apiFetch("/applications/archive", { method: "POST", body: { name } });
  },
  unarchiveApplication(name: string): Promise<{ application: Application }> {
    return apiFetch("/applications/unarchive", { method: "POST", body: { name } });
  },
  // The application page's read model: status, findings and one
  // EnvironmentOverview per environment (or only `envs` when given).
  applicationOverview(
    name: string,
    envs?: string[],
    request?: ApiRequestOptions,
    schemaVersion?: number,
  ): Promise<ApplicationOverview> {
    const env = envs && envs.length > 0 ? envs.join(",") : undefined;
    return apiFetch(
      `/applications/overview${qs({ name, env, schema_version: schemaVersion })}`,
      request,
    );
  },
  // The rows-free fleet form: every application with per-environment status.
  fleetOverview(request?: ApiRequestOptions): Promise<FleetOverview> {
    return apiFetch("/applications/overview", request);
  },
  // Write values, create a release and activate it in one call. Every
  // evaluated outcome is a 200 with `status`; only preflight errors throw.
  ship(req: ShipRequest): Promise<ShipResult> {
    return apiFetch("/applications/ship", { method: "POST", body: req });
  },
  migrateApplicationSchema(
    application: string,
    req: SchemaMigrationRequest,
  ): Promise<SchemaMigrationResponse> {
    return apiFetch(`/applications/${encodeURIComponent(application)}/schema-migration`, {
      method: "POST",
      body: req,
    });
  },
  cloneEnvironment(req: CloneEnvironmentRequest): Promise<CloneEnvironmentResponse> {
    return apiFetch("/applications/environments/clone", { method: "POST", body: req });
  },
  putApplicationParameter(req: {
    application: string;
    key: string;
    value: string;
    content_type: string;
    metadata_json: string;
    preserve_metadata?: boolean;
    environments: string[];
  }): Promise<{ results: ApplicationWriteResult[] }> {
    return apiFetch("/applications/parameters", { method: "PUT", body: req });
  },
  importApplicationDefaults(req: {
    env: string;
    app: string;
    artifact: DefaultsArtifactBody;
    overwrite?: boolean;
    updateDefinition?: boolean;
    execute?: boolean;
    planDigest?: string;
    schemaVersion?: number;
  }): Promise<DefaultsApplyResponse> {
    return apiFetch(
      `/applications/defaults${qs({
        env: req.env,
        app: req.app,
        schema_version: req.schemaVersion,
        overwrite: req.overwrite ? "true" : undefined,
        update_definition: req.updateDefinition ? "true" : undefined,
        execute: req.execute ? "true" : undefined,
        plan_digest: req.planDigest,
      })}`,
      { method: "POST", rawBody: req.artifact },
    );
  },

  // --- Namespaces ---
  listNamespaces(
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
  ): Promise<ListNamespacesResponse> {
    return apiFetch<ListNamespacesResponse>(
      `/namespaces${qs({ page_size: pageSize, page_token: pageToken })}`,
      request,
    );
  },
  createNamespace(req: CreateNamespaceRequest): Promise<{ namespace: Namespace }> {
    return apiFetch<{ namespace: Namespace }>("/namespaces", {
      method: "POST",
      body: req,
    });
  },
  updateNamespace(req: UpdateNamespaceRequest): Promise<{ namespace: Namespace }> {
    return apiFetch<{ namespace: Namespace }>("/namespaces", {
      method: "PATCH",
      body: req,
    });
  },
  deleteNamespace(ns: NamespaceRef): Promise<Record<string, never>> {
    return apiFetch<Record<string, never>>(`/namespaces${qs({ env: ns.env, app: ns.app })}`, {
      method: "DELETE",
    });
  },

  // --- Parameters ---
  listParameters(
    ns: NamespaceRef,
    keyPrefix?: string,
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
  ): Promise<ListParametersResponse> {
    return apiFetch<ListParametersResponse>(
      `/parameters${qs({
        env: ns.env,
        app: ns.app,
        key_prefix: keyPrefix,
        page_size: pageSize,
        page_token: pageToken,
      })}`,
      request,
    );
  },
  getParameter(
    ref: ResourceRef,
    version?: number,
    label?: string,
    request?: ApiRequestOptions,
  ): Promise<{ parameter: Parameter }> {
    return apiFetch<{ parameter: Parameter }>(
      `/parameters/get${qs({ env: ref.env, app: ref.app, key: ref.key, version, label })}`,
      request,
    );
  },
  parameterMetadata(ref: ResourceRef, request?: ApiRequestOptions): Promise<ParameterMetadata> {
    return apiFetch<ParameterMetadata>(
      `/parameters/metadata${qs({ env: ref.env, app: ref.app, key: ref.key })}`,
      request,
    );
  },
  putParameter(req: PutParameterRequest): Promise<PutParameterResponse> {
    return apiFetch<PutParameterResponse>("/parameters", { method: "PUT", body: req });
  },
  deleteParameter(ref: ResourceRef): Promise<RevisionResponse> {
    return apiFetch<RevisionResponse>(
      `/parameters${qs({ env: ref.env, app: ref.app, key: ref.key })}`,
      { method: "DELETE" },
    );
  },

  // --- Secrets ---
  listSecrets(
    ns: NamespaceRef,
    keyPrefix?: string,
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
  ): Promise<ListSecretsResponse> {
    return apiFetch<ListSecretsResponse>(
      `/secrets${qs({
        env: ns.env,
        app: ns.app,
        key_prefix: keyPrefix,
        page_size: pageSize,
        page_token: pageToken,
      })}`,
      request,
    );
  },
  secretMetadata(
    ref: ResourceRef,
    request?: ApiRequestOptions,
  ): Promise<{ secret: SecretMetadata }> {
    return apiFetch<{ secret: SecretMetadata }>(
      `/secrets/metadata${qs({ env: ref.env, app: ref.app, key: ref.key })}`,
      request,
    );
  },
  // Binding keys are operation-local request fields and are never retained.
  createSecret(req: CreateSecretRequest): Promise<CreateSecretResponse> {
    return secretApiFetch<CreateSecretResponse>("/secrets", { method: "POST", body: req });
  },
  revealSecret(
    ref: ResourceRef,
    version: number,
    label: string,
    bindingKey?: string,
    request?: ApiRequestOptions,
  ): Promise<RevealSecretResponse> {
    return secretApiFetch<RevealSecretResponse>("/secrets/reveal", {
      ...request,
      method: "POST",
      body: {
        env: ref.env,
        app: ref.app,
        key: ref.key,
        version,
        label,
        ...(bindingKey ? { binding_key: bindingKey } : null),
      },
    });
  },
  bindSecret(
    ref: ResourceRef,
    expectedCurrentVersion: number,
    bindingKey: string,
    request?: ApiRequestOptions,
  ): Promise<SecretVersionTransitionResponse> {
    return secretApiFetch<SecretVersionTransitionResponse>("/secrets/bind", {
      ...request,
      method: "POST",
      body: {
        env: ref.env,
        app: ref.app,
        key: ref.key,
        expected_current_version: expectedCurrentVersion,
        binding_key: bindingKey,
      },
    });
  },
  unbindSecret(
    ref: ResourceRef,
    expectedCurrentVersion: number,
    bindingKey: string,
    request?: ApiRequestOptions,
  ): Promise<SecretVersionTransitionResponse> {
    return secretApiFetch<SecretVersionTransitionResponse>("/secrets/unbind", {
      ...request,
      method: "POST",
      body: {
        env: ref.env,
        app: ref.app,
        key: ref.key,
        expected_current_version: expectedCurrentVersion,
        binding_key: bindingKey,
      },
    });
  },
  previewSecretBindingCohort(
    ref: ResourceRef,
    anchorVersion: number,
    bindingKey: string,
    request?: ApiRequestOptions,
  ): Promise<SecretBindingCohortResponse> {
    return secretApiFetch<SecretBindingCohortResponse>("/secrets/binding-cohort/preview", {
      ...request,
      method: "POST",
      body: {
        env: ref.env,
        app: ref.app,
        key: ref.key,
        anchor_version: anchorVersion,
        binding_key: bindingKey,
      },
    });
  },
  rotateSecretBindingKey(
    ref: ResourceRef,
    expectedCurrentVersion: number,
    bindingKey: string,
    newBindingKey: string,
    request?: ApiRequestOptions,
  ): Promise<SecretVersionTransitionResponse> {
    return secretApiFetch<SecretVersionTransitionResponse>("/secrets/binding-key/rotate", {
      ...request,
      method: "POST",
      body: {
        env: ref.env,
        app: ref.app,
        key: ref.key,
        expected_current_version: expectedCurrentVersion,
        binding_key: bindingKey,
        new_binding_key: newBindingKey,
      },
    });
  },
  purgeSecretBindingCohort(
    ref: ResourceRef,
    anchorVersion: number,
    bindingKey: string,
    expectedRevision: number,
    expectedAffectedVersions: number[],
    request?: ApiRequestOptions,
  ): Promise<SecretBindingCohortResponse> {
    return secretApiFetch<SecretBindingCohortResponse>(
      "/secrets/binding-cohort/purge",
      {
        ...request,
        method: "POST",
        body: {
          env: ref.env,
          app: ref.app,
          key: ref.key,
          anchor_version: anchorVersion,
          binding_key: bindingKey,
          expected_revision: expectedRevision,
          expected_affected_versions: expectedAffectedVersions,
        },
      },
      true,
    );
  },
  previewSecretUnboundVersions(
    ref: ResourceRef,
    request?: ApiRequestOptions,
  ): Promise<SecretVersionSetResponse> {
    return secretApiFetch<SecretVersionSetResponse>("/secrets/unbound-versions/preview", {
      ...request,
      method: "POST",
      body: { env: ref.env, app: ref.app, key: ref.key },
    });
  },
  purgeSecretUnboundVersions(
    ref: ResourceRef,
    expectedRevision: number,
    expectedAffectedVersions: number[],
    request?: ApiRequestOptions,
  ): Promise<SecretVersionSetResponse> {
    return secretApiFetch<SecretVersionSetResponse>(
      "/secrets/unbound-versions/purge",
      {
        ...request,
        method: "POST",
        body: {
          env: ref.env,
          app: ref.app,
          key: ref.key,
          expected_revision: expectedRevision,
          expected_affected_versions: expectedAffectedVersions,
        },
      },
      true,
    );
  },
  disableSecret(ref: ResourceRef, version: number, enable: boolean): Promise<RevisionResponse> {
    return apiFetch<RevisionResponse>("/secrets/disable", {
      method: "POST",
      body: { env: ref.env, app: ref.app, key: ref.key, version, enable },
    });
  },
  destroySecret(ref: ResourceRef, version: number): Promise<RevisionResponse> {
    return apiFetch<RevisionResponse>("/secrets/destroy", {
      method: "POST",
      body: { env: ref.env, app: ref.app, key: ref.key, version },
    });
  },
  promoteSecret(ref: ResourceRef, version: number): Promise<PromoteSecretResponse> {
    return apiFetch<PromoteSecretResponse>("/secrets/promote", {
      method: "POST",
      body: { env: ref.env, app: ref.app, key: ref.key, version },
    });
  },
  deleteSecret(ref: ResourceRef): Promise<RevisionResponse> {
    return apiFetch<RevisionResponse>(
      `/secrets${qs({ env: ref.env, app: ref.app, key: ref.key })}`,
      { method: "DELETE" },
    );
  },

  // --- Policies ---
  listPolicies(
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
  ): Promise<ListPoliciesResponse> {
    return apiFetch<ListPoliciesResponse>(
      `/policies${qs({ page_size: pageSize, page_token: pageToken })}`,
      request,
    );
  },
  createPolicy(policy: Policy): Promise<{ policy: Policy }> {
    return apiFetch<{ policy: Policy }>("/policies", { method: "POST", body: { policy } });
  },
  updatePolicy(policy: Policy): Promise<{ policy: Policy }> {
    return apiFetch<{ policy: Policy }>("/policies", { method: "PUT", body: { policy } });
  },
  deletePolicy(name: string): Promise<Record<string, never>> {
    return apiFetch<Record<string, never>>(`/policies${qs({ name })}`, { method: "DELETE" });
  },

  // --- Identities ---
  listIdentities(
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
  ): Promise<ListIdentitiesResponse> {
    return apiFetch<ListIdentitiesResponse>(
      `/identities${qs({ page_size: pageSize, page_token: pageToken })}`,
      request,
    );
  },
  createIdentity(req: CreateIdentityRequest): Promise<CreateIdentityResponse> {
    return apiFetch<CreateIdentityResponse>("/identities", {
      method: "POST",
      body: req,
    });
  },
  externalMTLS(request?: ApiRequestOptions): Promise<ExternalMTLSStatus> {
    return apiFetch<ExternalMTLSStatus>("/external-mtls", request);
  },
  setIdentityExternalMTLS(name: string, enabled: boolean): Promise<Record<string, never>> {
    return apiFetch<Record<string, never>>(
      `/identities/${encodeURIComponent(name)}/external-mtls`,
      {
        method: "POST",
        body: { enabled },
      },
    );
  },
  issueCert(name: string, ttlSeconds: number): Promise<IssueCertResponse> {
    return apiFetch<IssueCertResponse>("/identities/issue-cert", {
      method: "POST",
      body: { name, ttl_seconds: ttlSeconds },
    });
  },
  revokeCert(name: string, serial: string): Promise<Record<string, never>> {
    return apiFetch<Record<string, never>>("/identities/revoke-cert", {
      method: "POST",
      body: { name, serial },
    });
  },
  // Rotate a token identity's bearer token: mints a new one and invalidates
  // the old. Shown once, like a create-time token. mTLS identities rotate via
  // issueCert instead.
  rotateIdentity(name: string): Promise<RotateIdentityResponse> {
    return apiFetch<RotateIdentityResponse>("/identities/rotate", {
      method: "POST",
      body: { name },
    });
  },
  revokeIdentity(name: string): Promise<Record<string, never>> {
    return apiFetch<Record<string, never>>("/identities/revoke", {
      method: "POST",
      body: { name },
    });
  },

  // --- Audit ---
  listAudit(filters: AuditFilters, request?: ApiRequestOptions): Promise<ListAuditResponse> {
    return apiFetch<ListAuditResponse>(
      `/audit${qs({
        env: filters.env,
        app: filters.app,
        key_prefix: filters.key_prefix,
        actor: filters.actor,
        event_type: filters.event_type,
        from_unix_ms: filters.from_unix_ms,
        to_unix_ms: filters.to_unix_ms,
        page_size: filters.page_size,
        page_token: filters.page_token,
      })}`,
      request,
    );
  },

  // --- Security posture ---
  // Admin-only. Both windows accept a Go duration ("720h") or a day count
  // ("30d"); omitting one asks the server for its 30-day default rather than
  // guessing it here.
  posture(filters: PostureFilters = {}, request?: ApiRequestOptions): Promise<PostureResponse> {
    return apiFetch<PostureResponse>(
      `/posture${qs({ cert_window: filters.cert_window, secret_window: filters.secret_window })}`,
      request,
    );
  },

  // --- Subscribers ---
  subscribers(request?: ApiRequestOptions): Promise<SubscribersResponse> {
    return apiFetch<SubscribersResponse>("/subscribers", request);
  },

  // --- Configuration releases ---
  releaseSchemaVersions(
    ns: NamespaceRef,
    name?: string,
    pageToken?: string,
    request?: ApiRequestOptions,
  ): Promise<{ schema_versions: number[]; next_page_token: string }> {
    return apiFetch(
      `/releases/schema-versions${qs({ env: ns.env, app: ns.app, name, page_size: 100, page_token: pageToken })}`,
      request,
    );
  },
  listReleases(
    ns: NamespaceRef,
    name?: string,
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
    schemaVersion?: number,
  ): Promise<{ releases: ReleaseSummary[]; next_page_token: string }> {
    return apiFetch(
      `/releases${qs({ env: ns.env, app: ns.app, name, schema_version: schemaVersion, page_size: pageSize, page_token: pageToken })}`,
      request,
    );
  },
  // The console's release comparison: both sides, per-alias rows, values on
  // changed rows under the server's size cap, never a secret value.
  releaseDiff(req: ReleaseDiffQuery, request?: ApiRequestOptions): Promise<ReleaseDiffResponse> {
    return apiFetch<ReleaseDiffResponse>(
      `/releases/diff${qs({
        env: req.env,
        app: req.app,
        name: req.name,
        schema_version: req.schemaVersion,
        from: req.from,
        to: req.to,
        to_env: req.toEnv,
        to_schema_version: req.toSchemaVersion,
        values: req.values === false ? 0 : undefined,
      })}`,
      request,
    );
  },
  createRelease(req: CreateReleaseRequest): Promise<{ release: ConfigurationRelease }> {
    return apiFetch("/releases", { method: "POST", body: req });
  },
  getRelease(
    ns: NamespaceRef,
    name: string,
    version: number,
    schemaVersion: number,
    request?: ApiRequestOptions,
  ): Promise<{ release: ConfigurationRelease }> {
    return apiFetch(
      `/releases/get${qs({ env: ns.env, app: ns.app, name, version, schema_version: schemaVersion })}`,
      request,
    );
  },
  getActiveRelease(
    ns: NamespaceRef,
    name: string,
    schemaVersion: number,
    request?: ApiRequestOptions,
  ): Promise<{
    release: ConfigurationRelease;
    activation_revision: number;
    previous_version: number;
  }> {
    return apiFetch(
      `/releases/active${qs({ env: ns.env, app: ns.app, name, schema_version: schemaVersion })}`,
      request,
    );
  },
  validateRelease(
    ns: NamespaceRef,
    name: string,
    version: number,
    schemaVersion: number,
  ): Promise<ValidateReleaseResponse> {
    return apiFetch("/releases/validate", {
      method: "POST",
      body: { namespace: ns, name, version, schema_version: schemaVersion },
    });
  },
  activateRelease(
    ns: NamespaceRef,
    name: string,
    version: number,
    schemaVersion: number,
    expected?: number,
  ): Promise<ActivateReleaseResponse> {
    return apiFetch("/releases/activate", {
      method: "POST",
      body: {
        namespace: ns,
        name,
        version,
        schema_version: schemaVersion,
        expected_current_version: expected,
      },
    });
  },
  // Re-activates the previous version of `name`. A 409 means the active
  // version moved past `expected_current_version`; `changed: false` means the
  // previous version was already active.
  rollbackRelease(req: RollbackRequest): Promise<RollbackResponse> {
    return apiFetch("/releases/rollback", { method: "POST", body: req });
  },
  releaseSubscribers(
    ns: NamespaceRef,
    name: string,
    pageSize?: number,
    pageToken?: string,
    request?: ApiRequestOptions,
    schemaVersion?: number,
  ): Promise<ReleaseSubscribersPage> {
    return apiFetch(
      `/release-subscribers${qs({ env: ns.env, app: ns.app, name, schema_version: schemaVersion, page_size: pageSize, page_token: pageToken })}`,
      request,
    );
  },
  // Live rollout state for one release name. Resolves when the server ends the
  // stream (event `end`) or closes it; rejects with an AbortError when `signal`
  // fires, and with ApiError("unimplemented") when the server has no stream
  // endpoint, so callers can fall back to polling releaseSubscribers.
  subscriberStream(
    ns: NamespaceRef,
    name: string,
    schemaVersionOrOpts:
      | number
      | { signal?: AbortSignal; onSnapshot: (snapshot: SubscriberStreamSnapshot) => void },
    maybeOpts?: { signal?: AbortSignal; onSnapshot: (snapshot: SubscriberStreamSnapshot) => void },
  ): Promise<void> {
    const schemaVersion = typeof schemaVersionOrOpts === "number" ? schemaVersionOrOpts : 0;
    const opts = typeof schemaVersionOrOpts === "number" ? maybeOpts! : schemaVersionOrOpts;
    return openSubscriberStream(
      `/release-subscribers/stream${qs({ env: ns.env, app: ns.app, name, schema_version: schemaVersion })}`,
      opts,
    );
  },
  listSchemas(
    application?: string,
    releaseName?: string,
    pageToken?: string,
    request?: ApiRequestOptions,
  ): Promise<{ schemas: ConfigurationSchema[]; next_page_token: string }> {
    return apiFetch(
      `/configuration-schemas${qs({ application, release_name: releaseName, page_token: pageToken })}`,
      request,
    );
  },
  createSchema(
    application: string,
    schemaJson: string,
    metadataJson = "{}",
  ): Promise<{ schema: ConfigurationSchema }> {
    return apiFetch("/configuration-schemas", {
      method: "POST",
      body: { application, schema_json: schemaJson, metadata_json: metadataJson },
    });
  },

  // --- Keys ---
  keys(request?: ApiRequestOptions): Promise<KeysResponse> {
    return apiFetch<KeysResponse>("/keys", request);
  },
};

const UNIMPLEMENTED_MESSAGE = "Live subscriber updates are not available on this server.";

async function openSubscriberStream(
  path: string,
  {
    signal,
    onSnapshot,
  }: { signal?: AbortSignal; onSnapshot: (s: SubscriberStreamSnapshot) => void },
): Promise<void> {
  const headers: Record<string, string> = { Accept: "text/event-stream" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  let res: Response;
  try {
    // No timeout: a healthy stream stays open indefinitely and the server
    // sends a keep-alive comment every 15 s. `signal` is the only way out.
    res = await fetch(`${API_BASE}${path}`, { headers, cache: "no-store", signal });
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new ApiError("unavailable", "Could not reach the server. Check your connection.", 0);
  }

  if (res.status === 401) {
    expireToken(token);
    throw new ApiError("unauthenticated", "Your session has ended.", 401);
  }
  if (res.status === 404 || res.status === 405 || res.status === 501) {
    throw new ApiError("unimplemented", UNIMPLEMENTED_MESSAGE, res.status);
  }
  if (!res.ok) {
    let env: ApiErrorEnvelope | null = null;
    try {
      env = JSON.parse(await res.text()) as ApiErrorEnvelope;
    } catch {
      env = null;
    }
    throw new ApiError(
      env?.error?.code ?? httpStatusToCode(res.status),
      env?.error?.message || res.statusText || "Request failed",
      res.status,
      Array.isArray(env?.error?.validation_errors) ? env.error.validation_errors : [],
    );
  }
  const contentType = res.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().startsWith("text/event-stream")) {
    throw new ApiError("unimplemented", UNIMPLEMENTED_MESSAGE, res.status);
  }
  if (!res.body) {
    throw new ApiError("internal", "The server returned an empty stream.", res.status);
  }

  await readEventStream(
    res.body,
    (message) => {
      if (message.event === "end") return "stop";
      if (message.event === "snapshot") {
        onSnapshot(JSON.parse(message.data) as SubscriberStreamSnapshot);
      }
      return undefined;
    },
    signal,
  );
}

export interface ReleaseSubscribersPage {
  instances?: import("@/lib/types").SubscriberInstance[];
  summary?: import("@/lib/types").OverviewRollout;
  projection_revision?: string;
  subscribers: ReleaseSubscriberState[];
  current_revision: number;
  next_page_token: string;
}
