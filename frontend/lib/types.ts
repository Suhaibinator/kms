// Types mirror the HTTP API contract in docs/http-api.md exactly.
// Field names must match the JSON wire format; do not rename.
//
// Namespace-native model: a resource is addressed by a namespace (env, app)
// plus a relative key. The old flat `path` string is gone from the wire;
// `/env/app/key` survives only as a display format (see lib/format.ts).

import {
  PARAMETER_CONTENT_TYPES as CONTENT_TYPES,
  KNOWN_OPERATIONS,
  OPERATION_WILDCARD_CATEGORIES,
} from "@/lib/validation";

export type IdentityKind = "admin" | "client";

// Authentication methods a namespace admits and an identity may present.
export type AuthMethod = "mtls" | "token";

// A namespace address. Both fields are required to name a namespace.
export interface NamespaceRef {
  env: string;
  app: string;
}

export interface Identity {
  name: string;
  kind: IdentityKind;
  disabled?: boolean;
  created_at_unix_ms?: number;
  // Bound namespace, or null/absent for unbound (admin/tooling) identities.
  namespace?: NamespaceRef | null;
  // How the current session authenticated ("mtls" | "token"); only set on the
  // signed-in identity, from /whoami.
  auth_method?: string;
  has_token?: boolean;
  // A client must also have a matching rule in the operator's trust file.
  external_mtls?: boolean;
  certs?: IdentityCert[];
}

export interface IdentityCert {
  serial: string;
  fingerprint: string;
  not_after_unix_ms: number;
  // Zero when the cert is still valid; a timestamp once revoked.
  revoked_at_unix_ms: number;
  created_at_unix_ms: number;
}

// One-time PEM bundle returned when a client certificate is issued. The
// private key is shown exactly once and never stored server-side.
export interface CertBundle {
  cert_pem: string;
  key_pem: string;
  serial: string;
  not_after_unix_ms: number;
}

export interface LoginResponse {
  identity: {
    name: string;
    kind: IdentityKind;
  };
  // How the credentials presented at login were accepted ("mtls" | "token").
  // Absent on servers older than admin client-certificate support.
  auth_method?: string;
}

export interface HealthResponse {
  healthy: boolean;
  ready: boolean;
  version: string;
  current_revision: number;
  // The gRPC listener SDKs connect to, and whether it serves TLS. Surfaced by
  // the Connect SDK panel; `tls_enabled: false` is a warning, not a detail.
  grpc_addr: string;
  tls_enabled: boolean;
  // Whether the server makes admins present a client certificate on top of
  // their token, and whether *this* connection presented a chain-verified one.
  // Both are unauthenticated, so the login page can explain a missing
  // certificate without becoming an oracle for token validity.
  admin_client_cert_required: boolean;
  client_cert_presented: boolean;
}

export interface ApiErrorEnvelope {
  error: {
    code: string;
    message: string;
    validation_errors?: ReleaseValidationError[];
  };
}

// --- Namespaces ---

export interface Namespace {
  env: string;
  app: string;
  description: string;
  allowed_auth_methods: AuthMethod[];
  created_by: string;
  created_at_unix_ms: number;
  parameter_count: number;
  secret_count: number;
  identity_count?: number;
}

export interface ListNamespacesResponse {
  namespaces: Namespace[];
  next_page_token: string;
}

export interface CreateNamespaceRequest {
  env: string;
  app: string;
  description: string;
  allowed_auth_methods: AuthMethod[];
}

// PATCH body: env/app identify the namespace; description + auth methods are
// a full replacement.
export interface UpdateNamespaceRequest {
  env: string;
  app: string;
  description: string;
  allowed_auth_methods: AuthMethod[];
}

// --- Applications ---

export interface ApplicationContractField {
  alias: string;
  kind: "parameter" | "secret";
  content_type?: string;
}

export interface Application {
  name: string;
  description: string;
  release_name: string;
  schema_version: number;
  contract: ApplicationContractField[];
  created_by: string;
  created_at_unix_ms: number;
  updated_at_unix_ms: number;
  archived_at_unix_ms: number;
  archived_by: string;
  environment_count: number;
}

export interface ApplicationConfigurationCell {
  present: boolean;
  value?: string;
  content_type: string;
  version: number;
  bound?: boolean;
}

export interface ApplicationConfigurationRow {
  key: string;
  kind: "parameter" | "secret";
  environments: Record<string, ApplicationConfigurationCell>;
}

export interface ApplicationDashboard {
  application: Application;
  environments: Namespace[];
  rows: ApplicationConfigurationRow[];
}

export interface ApplicationWriteResult {
  environment: string;
  version: number;
  revision: number;
  error?: string;
}

// --- Parameters ---

export interface ParameterLabels {
  [label: string]: number;
}

export interface Parameter {
  env: string;
  app: string;
  key: string;
  value: string;
  content_type: string;
  version: number;
  metadata_json: string;
  created_by: string;
  created_at_unix_ms: number;
  labels: ParameterLabels;
}

export interface ListParametersResponse {
  parameters: Parameter[];
  next_page_token: string;
}

export interface ParameterVersionMeta {
  version: number;
  content_type: string;
  state: string;
  created_by: string;
  created_at_unix_ms: number;
  metadata_json: string;
}

export interface ParameterMetadata {
  env: string;
  app: string;
  key: string;
  content_type: string;
  metadata_json: string;
  created_at_unix_ms: number;
  updated_at_unix_ms: number;
  labels: ParameterLabels;
  versions: ParameterVersionMeta[];
}

export interface PutParameterRequest {
  create_only?: boolean;
  env: string;
  app: string;
  key: string;
  value: string;
  content_type: string;
  metadata_json: string;
}

export interface PutParameterResponse {
  version: number;
  revision: number;
}

export interface RevisionResponse {
  revision: number;
}

// --- Secrets ---

export type SecretVersionState = "enabled" | "disabled" | "destroyed";

export interface SecretVersion {
  version: number;
  state: SecretVersionState;
  bound: boolean;
  created_by: string;
  created_at_unix_ms: number;
  destroyed_at_unix_ms: number;
  expires_at_unix_ms: number;
  metadata_json: string;
}

export interface SecretMetadata {
  env: string;
  app: string;
  key: string;
  content_type: string;
  bound: boolean;
  metadata_json: string;
  created_at_unix_ms: number;
  updated_at_unix_ms: number;
  labels: ParameterLabels;
  versions: SecretVersion[];
}

export interface ListSecretsResponse {
  secrets: SecretMetadata[];
  next_page_token: string;
}

export interface CreateSecretRequest {
  env: string;
  app: string;
  key: string;
  value_base64: string;
  content_type: string;
  metadata_json: string;
  binding_key?: string;
  create_only?: boolean;
  expires_at_unix_ms: number;
}

export interface CreateSecretResponse {
  version: number;
  revision: number;
}

export interface RevealSecretResponse {
  env: string;
  app: string;
  key: string;
  version: number;
  value_base64: string;
  content_type: string;
}

export interface PromoteSecretResponse {
  current_version: number;
  previous_version: number;
  revision: number;
}

export interface SecretVersionTransitionResponse {
  current_version: number;
  previous_version: number;
  revision: number;
}

export interface SecretBindingCohortResponse {
  anchor_version: number;
  affected_versions: number[];
  revision: number;
}

export interface SecretVersionSetResponse {
  affected_versions: number[];
  revision: number;
}

// --- Policies ---

// A rule grants an operation over a whole namespace. env/app are exact or "*".
// There is no key field: the namespace (env, app) is the unit of authorization,
// so a grant applies to every key in the matched namespace.
export interface PolicyRule {
  operation: string;
  env: string;
  app: string;
}

export interface Policy {
  name: string;
  subject: string;
  allow: PolicyRule[];
  deny: PolicyRule[];
  created_at_unix_ms: number;
  updated_at_unix_ms: number;
}

export interface ListPoliciesResponse {
  policies: Policy[];
  next_page_token: string;
}

// --- Identities ---

export interface ListIdentitiesResponse {
  identities: Identity[];
  next_page_token: string;
}

export interface ExternalMTLSStatus {
  revision: string;
  error?: string;
  /** A rejected automatic update leaves the displayed revision and anchors active. */
  last_reload_error?: string;
  anchors: Array<{
    name: string;
    error?: string;
    mappings: Array<{
      uri: string;
      identity: string;
      last_success_unix_ms?: number;
      last_serial?: string;
    }>;
  }>;
}

export interface CreateIdentityRequest {
  name: string;
  kind: IdentityKind;
  // null = unbound. When set, the identity gets the implicit home-namespace
  // grant for reads/lists within it.
  namespace: NamespaceRef | null;
  // external-mtls is a registration choice. It never appears on a namespace.
  auth_methods: AuthMethod[] | ["external-mtls"];
  // Only meaningful when auth_methods includes "mtls".
  cert_ttl_seconds: number;
}

// token present only when auth_methods included "token"; cert present only
// when it included "mtls". Both are shown exactly once.
export interface CreateIdentityResponse {
  identity: Identity;
  token?: string;
  cert?: CertBundle;
}

export interface IssueCertResponse {
  cert: CertBundle;
}

// One-time new bearer token from rotating a token identity's credential.
export interface RotateIdentityResponse {
  token: string;
}

export interface WhoAmIResponse {
  name: string;
  kind: IdentityKind;
  namespace: NamespaceRef | null;
  auth_method: string;
}

export interface CaResponse {
  cert_pem: string;
}

// --- Audit ---

export interface AuditEvent {
  id: number;
  event_type: string;
  actor_identity: string;
  actor_type: string;
  resource_type: string;
  resource_env: string;
  resource_app: string;
  resource_key: string;
  resource_version: number;
  resource_namespace_id: number;
  decision: string;
  source_ip: string;
  user_agent: string;
  request_id: string;
  created_at_unix_ms: number;
  metadata_json: string;
}

export interface ListAuditResponse {
  events: AuditEvent[];
  next_page_token: string;
}

export interface AuditFilters {
  env?: string;
  app?: string;
  key_prefix?: string;
  actor?: string;
  event_type?: string;
  from_unix_ms?: number;
  to_unix_ms?: number;
  page_size?: number;
  page_token?: string;
}

// --- Security posture ---
//
// The one response whose timestamps are RFC 3339 strings rather than
// *_unix_ms, and whose windows are Go duration strings ("720h0m0s"). It is
// metadata about credentials and never carries one: identities appear by name,
// certificates by serial and expiry, secrets by address. Nothing here is a
// secret value, a token, key material, or a certificate PEM — do not add a
// field that would be.

export interface PostureWindows {
  cert: string;
  secret: string;
  // Fixed at 14 days server-side, so the page, the startup warning and the
  // kms_admin_certs_expiring_soon gauge agree on what "expiring" means.
  admin_cert: string;
}

export interface PostureKek {
  active_id: string;
  created_at: string;
  age_seconds: number;
  // Every KEK ever recorded, active and retired: 1 means never rotated.
  generations: number;
}

export interface PostureAuth {
  tls_enabled: boolean;
  mtls_enabled: boolean;
  admin_client_cert_required: boolean;
}

export interface PostureAudit {
  enabled: boolean;
  // "forever" when nothing is ever retired, else a Go duration.
  retain_duration: string;
  archive_enabled: boolean;
}

export interface ExpiringAdminCert {
  identity: string;
  serial: string;
  not_after: string;
}

export interface ExpiringIdentityCert {
  identity: string;
  // The identity's bound namespace; empty for unbound identities.
  env: string;
  app: string;
  serial: string;
  not_after: string;
}

export interface ExpiringSecretVersion {
  env: string;
  app: string;
  key: string;
  version: number;
  expires_at: string;
}

// A capped list plus the true count behind it. `truncated` says the two
// disagree, so the page can say it is showing only the first rows.
export interface PostureList<T> {
  items: T[];
  total: number;
  truncated: boolean;
}

export interface PostureChangeLog {
  rows: number;
  last_revision: number;
  oldest_revision: number;
}

export interface PostureResponse {
  generated_at: string;
  windows: PostureWindows;
  kek: PostureKek;
  auth: PostureAuth;
  audit: PostureAudit;
  metrics_enabled: boolean;
  admin_certs: {
    // Enabled admins with no valid client certificate: they cannot
    // authenticate at all while the requirement is enforced.
    lacking: string[];
    expiring: ExpiringAdminCert[];
  };
  identity_certs_expiring: PostureList<ExpiringIdentityCert>;
  secret_versions_expiring: PostureList<ExpiringSecretVersion>;
  changelog: PostureChangeLog;
}

export interface PostureFilters {
  cert_window?: string;
  secret_window?: string;
}

// --- Subscribers ---

export interface Subscriber {
  session_id?: string;
  effective?: SubscriberInstance;
  release_name?: string;
  schema_version?: number;
  release_state?: string;
  release_version?: number;
  release_revision?: number;
  client_name: string;
  instance_id: string;
  identity: string;
  // For namespace streams, a subscriber receives every
  // change in each of these namespaces; there is no per-key filtering on the
  // wire (any narrower interest is applied client-side in the callback).
  namespaces: NamespaceRef[];
  remote_addr: string;
  connected_at_unix_ms: number;
  last_heartbeat_unix_ms: number;
  last_acked_revision: number;
}

export interface SubscribersResponse {
  subscribers: Subscriber[];
  current_revision: number;
}

// --- Configuration releases ------------------------------------------------

export type ReleaseEntryKind = "parameter" | "secret";

export interface ReleaseEntrySelector {
  alias: string;
  kind: ReleaseEntryKind;
  ref: ResourceReference;
  version?: number;
  label?: string;
}

export interface ResourceReference {
  namespace: NamespaceRef;
  key: string;
}

export interface ConfigurationReleaseEntry {
  alias: string;
  kind: ReleaseEntryKind;
  ref: ResourceReference;
  version: number;
  content_type: string;
  metadata_json: string;
  parameter_digest: string;
}

export interface ConfigurationRelease {
  namespace: NamespaceRef;
  name: string;
  version: number;
  schema_version: number;
  entries: ConfigurationReleaseEntry[];
  digest: string;
  metadata_json: string;
  created_by: string;
  created_at_unix_ms: number;
}

export interface ReleaseSummary {
  release: ConfigurationRelease;
  current: boolean;
  previous: boolean;
  activation_revision: number;
}

export interface CreateReleaseRequest {
  namespace: NamespaceRef;
  name: string;
  schema_version?: number;
  entries: ReleaseEntrySelector[];
  metadata_json?: string;
}

export interface ReleaseValidationError {
  alias: string;
  code: string;
  schema_pointer: string;
  /** JSON pointer to the failing value inside the release object; keys only, never values. */
  instance_pointer?: string;
  message: string;
}

export interface ValidateReleaseResponse {
  valid: boolean;
  errors: ReleaseValidationError[];
}

export interface ConfigurationSchema {
  /** Omitted until first adoption; an empty array is an established empty contract. */
  contract?: ApplicationContractField[];
  application: string;
  release_name: string;
  version: number;
  schema_json: string;
  digest: string;
  metadata_json: string;
  created_by: string;
  created_at_unix_ms: number;
}

export interface SchemaMigrationContractField extends ApplicationContractField {
  /** Existing active-release alias that supplies this field; set for renames. */
  from_alias?: string;
}

export interface SchemaMigrationChange {
  alias: string;
  from_alias?: string;
  key?: string;
  value?: string;
  content_type?: string;
  version?: number;
}

export interface SchemaMigrationRequest {
  environment: string;
  schema_version: number;
  source_schema_version: number;
  contract: ApplicationContractField[];
  changes: SchemaMigrationChange[];
  metadata_json?: string;
  execute?: boolean;
  plan_digest?: string;
  expected_source_version?: number;
  expected_source_activation_revision?: number;
}

export interface SchemaMigrationEntry {
  alias: string;
  kind: ReleaseEntryKind;
  key: string;
  from_version?: number;
  to_version: number;
  source: string;
}

export interface SchemaMigrationResponse {
  plan_digest: string;
  valid: boolean;
  executed: boolean;
  release_name: string;
  source_version: number;
  source_activation_revision: number;
  schema_version: number;
  entries: SchemaMigrationEntry[];
  validation: ReleaseValidationError[];
  release?: ConfigurationRelease;
  activation?: {
    activation_revision: number;
    previous_version: number;
    changed: boolean;
  };
  affected_environments: Array<{
    environment: string;
    active_version: number;
    schema_version: number;
  }>;
  definition_changed: boolean;
}

export interface ActivateReleaseResponse {
  release: ConfigurationRelease;
  activation_revision: number;
  previous_version: number;
  changed: boolean;
}

export interface ReleaseSubscriberState {
  classification?: string;
  reason?: string;
  sequence?: number;
  last_applied_revision?: number;
  last_applied_sequence?: number;
  session_id?: string;
  target_revision?: number;
  pin_version?: number;
  pin_revision?: number;
  pinned_by?: string;
  pinned_at_unix_ms?: number;
  last_applied_version?: number;
  desired_version?: number;
  desired_revision?: number;

  namespace: NamespaceRef;
  release_name: string;
  schema_version?: number;
  client_name: string;
  instance_id: string;
  identity: string;
  state: "" | "received" | "prepared" | "applied" | "rejected"; // empty = transport registered, no lifecycle state yet
  release_version: number;
  activation_revision: number;
  rejection_category: string;
  diagnostic: string;
  client_timestamp_unix_ms: number;
  server_timestamp_unix_ms: number;
  connected: boolean;
  // Only meaningful for `applied`: the generation the instance runs differs
  // from the application's source-owned defaults (a hot override, or code
  // that has not adopted the release values yet).
  applied_divergent: boolean;
  divergent_field_count: number;
}

// --- Keys ---

export interface KeyMetadata {
  id: string;
  source: string;
  state: string;
  created_at_unix_ms: number;
}

export interface KeysResponse {
  keys: KeyMetadata[];
}

// The operation identifiers recognized by the policy engine,
// and the content types the server accepts for a parameter value.
//
// Both sets are defined once, in lib/validation.ts, alongside the validators
// that enforce them — a picker offering an option the validator rejects (or
// omitting one it accepts) is the drift this indirection exists to prevent.
// They are re-exported here because that is where the UI has always imported
// them from.
//
// The operation list is ordered for display: the global wildcard, then each
// category's wildcard followed by its own operations. Membership in it is
// exactly `policy.validOperationPattern`.
export const POLICY_OPERATIONS: string[] = [
  "*",
  ...OPERATION_WILDCARD_CATEGORIES.flatMap((category) => [
    `${category}:*`,
    ...KNOWN_OPERATIONS.filter((op) => op.startsWith(`${category}:`)),
  ]),
];

export const PARAMETER_CONTENT_TYPES: string[] = [...CONTENT_TYPES];

// --- Console aggregates ------------------------------------------------------
//
// Read-model endpoints the console composes its application, fleet and ship
// surfaces from. The backend computes every state and finding (readiness state
// machine); the frontend only renders. Copy for finding codes lives
// in lib/readiness.ts, keyed by `code` — `params` carry numbers and names,
// never values.

export type AppStatus = "blocked" | "setup" | "attention" | "ready";

export type EnvStatus =
  | "unknown"
  | "pinned"
  | "blocked"
  | "empty"
  | "incomplete"
  | "unreleased"
  | "degraded"
  | "rolling"
  | "drift"
  | "ready";

export type ValuesState = "empty" | "incomplete" | "complete";

export type ReleaseState = "none" | "active" | "drift" | "blocked";

export type RolloutState =
  | "no_subscribers"
  | "applied"
  | "rolling"
  | "degraded"
  | "unknown"
  | "pinned";

export type FindingCode =
  | "no_environments"
  | "contract_empty"
  | "schema_unpinned"
  | "schema_missing"
  | "schema_property_missing_alias"
  | "schema_required_missing_alias"
  | "alias_not_in_schema"
  | "contract_type_mismatch"
  | "contract_release_mismatch"
  | "release_pin_stale"
  | "resource_missing"
  | "kind_mismatch"
  | "content_type_mismatch"
  | "secret_unreadable"
  | "no_active_release"
  | "unreleased_changes"
  | "alias_not_in_release"
  | "no_subscribers"
  | "subscriber_other_release"
  | "instance_rejected"
  | "instance_divergent"
  | "instance_pending"
  | "rolled_back"
  | "previous_unavailable"
  | "production"
  | "insecure_listener";

export type FindingSeverity = "blocking" | "warning" | "info";

export interface Finding {
  code: FindingCode;
  severity: FindingSeverity;
  scope: {
    env?: string;
    alias?: string;
    instance?: string;
  };
  params: Record<string, string | number>;
}

// One contract alias resolved against an environment. `key` is absent when
// the alias resolved to nothing.
export interface OverviewValue {
  alias: string;
  kind: ReleaseEntryKind;
  key?: string;
  present: boolean;
  content_type?: string;
  current_version?: number;
  pinned_version?: number;
  bound?: boolean;
}

export interface OverviewActiveRelease {
  name: string;
  version: number;
  activation_revision: number;
  previous_version: number;
  created_by: string;
  created_at_unix_ms: number;
  is_rolled_back: boolean;
  schema_version: number;
  digest: string;
  entries: ConfigurationReleaseEntry[];
}

// An authoritative server projection, never reduced from raw history by the UI.
export interface SubscriberInstance {
  fleet_version?: number;
  classification?: string;
  reason?: string;
  sequence?: number;
  schema_version?: number;
  last_applied_revision?: number;
  last_applied_sequence?: number;
  session_id?: string;
  target_revision?: number;
  pin_version?: number;
  pin_revision?: number;
  pinned_by?: string;
  pinned_at_unix_ms?: number;
  last_applied_version?: number;
  desired_version?: number;
  desired_revision?: number;

  identity: string;
  client_name: string;
  instance_id: string;
  state: ReleaseSubscriberState["state"];
  release_version: number;
  activation_revision: number;
  rejection_category: string;
  diagnostic: string;
  connected: boolean;
  server_timestamp_unix_ms: number;
  applied_divergent: boolean;
  divergent_field_count: number;
}

export interface OverviewRollout {
  different_pins?: number;
  unknown?: number;
  complete?: boolean;
  pinned?: number;
  total: number;
  connected: number;
  applied_current: number;
  // Applied at the current revision but diverging from source defaults; a
  // warning, never a rollout failure.
  applied_divergent: number;
  rejected: number;
  pending: number;
  other_release_names: string[];
  // At most 50; `truncated` says whether more were dropped.
  rejected_instances: SubscriberInstance[];
  truncated: boolean;
}

export interface EnvironmentOverview {
  namespace: Namespace;
  production: boolean;
  status: EnvStatus;
  values_state: ValuesState;
  release_state: ReleaseState;
  // Only meaningful while release_state is active or drift.
  rollout_state: RolloutState;
  values: OverviewValue[];
  release: {
    active?: OverviewActiveRelease;
    latest_version: number;
    release_count: number;
  };
  rollout: OverviewRollout;
  findings: Finding[];
}

export interface ApplicationOverview {
  application: Application;
  status: AppStatus;
  findings: Finding[];
  environments: EnvironmentOverview[];
  // The matrix tab's rows, unchanged from ApplicationDashboard.
  rows: ApplicationConfigurationRow[];
  schema_json?: string;
}

export type DefaultsApplyStatus = "create" | "unchanged" | "update" | "blocked";

/** Opaque artifact bytes. Consumers must not decode or normalize this payload. */
export type DefaultsArtifactBody = ArrayBuffer;

export interface DefaultsApplyEntry {
  alias: string;
  key: string;
  content_type: string;
  status: DefaultsApplyStatus;
  current_version: number;
  applied_version: number;
  revision: number;
}

/** Value-free preview/result returned by the managed-defaults import endpoint. */
export interface DefaultsApplyResponse {
  profile: string;
  schema_sha256: string;
  artifact_digest: string;
  plan_digest: string;
  entries: DefaultsApplyEntry[];
  missing_secrets: string[];
  executed: boolean;
  definition_changed: boolean;
  definition_updated: boolean;
}

export interface FleetEnvironment {
  env: string;
  status: EnvStatus;
  production: boolean;
}

export interface FleetApplication {
  application: Application;
  status: AppStatus;
  environments: FleetEnvironment[];
}

export interface FleetOverview {
  applications: FleetApplication[];
}

// One row of a ship request. `value` writes a new parameter version;
// `version`/`label` pins an existing one without writing (drift opt-in, retry
// reuse). Secrets accept version/label only — their values never travel here.
export interface ShipChange {
  alias: string;
  value?: string;
  content_type?: string;
  version?: number;
  label?: string;
}

export interface ShipRequest {
  application: string;
  environment: string;
  schema_version?: number;
  changes: ShipChange[];
  metadata_json?: string;
  dry_run?: boolean;
  expected_active_version?: number;
  request_id?: string;
}

export type ShipEntryChange = "edited" | "pinned" | "included" | "missing";

export interface ShipPreviewEntry {
  alias: string;
  kind: ReleaseEntryKind;
  key: string;
  from_version?: number;
  to_version?: number;
  change: ShipEntryChange;
}

export interface ShipPreview {
  // The release the preview was built on: the active pins, or 0 when nothing
  // is active yet (then the base is `current`).
  base_version: number;
  release_name: string;
  schema_version: number;
  entries: ShipPreviewEntry[];
  validation: ValidateReleaseResponse;
  warnings: Finding[];
}

export type ShipStatus =
  | "preview"
  | "activated"
  | "rejected"
  | "release_created_not_activated"
  | "conflict";

export interface ShipResult {
  // 200 for every "we evaluated it" outcome; the status says what happened.
  status: ShipStatus;
  preview: ShipPreview;
  parameters: Array<{ alias: string; key: string; version: number; revision: number }>;
  release?: { name: string; version: number; digest: string };
  activation?: { activation_revision: number; previous_version: number; changed: boolean };
  error?: {
    code: string;
    message: string;
    validation_errors?: ReleaseValidationError[];
    current_version?: number;
  };
}

export interface CloneEnvironmentRequest {
  application: string;
  schema_version?: number;
  source_env: string;
  target_env: string;
  copy_values: boolean;
  auth_methods?: AuthMethod[];
  description?: string;
}

export type CloneItemAction = "copied" | "needs_value" | "exists" | "missing_in_source" | "error";

export interface CloneEnvironmentItem {
  alias: string;
  key: string;
  kind: ReleaseEntryKind;
  // Existing target keys are never overwritten → "exists". Secrets are never
  // copied → "needs_value".
  action: CloneItemAction;
  source_version?: number;
  target_version?: number;
  error?: string;
}

export interface CloneEnvironmentResponse {
  namespace: Namespace;
  namespace_created: boolean;
  items: CloneEnvironmentItem[];
  needs_value: string[];
}

export interface RollbackRequest {
  env: string;
  app: string;
  name: string;
  schema_version?: number;
  expected_current_version?: number;
}

export interface RollbackResponse {
  release: ConfigurationRelease;
  activation_revision: number;
  previous_version: number;
  rolled_back_from: number;
  changed: boolean;
}

// One `snapshot` frame on GET /release-subscribers/stream.
export interface SubscriberStreamSnapshot {
  instances?: SubscriberInstance[];
  projection_revision?: string;
  summary: OverviewRollout;
  subscribers: ReleaseSubscriberState[];
  current_revision: number;
  server_time_unix_ms: number;
}

export interface ConnectionResponse {
  tls_enabled: boolean;
  client_certificate: {
    identity_uri: string | null;
    fingerprint_sha256: string;
    not_after: string;
  } | null;
}

// --- Release diff ---
// Mirrors internal/server/httpserver/dto_console.go field for field; see
// docs/plans/release-diff-visualization.md §D3.

export type ReleaseDiffChange = "added" | "removed" | "changed" | "unchanged";
export type ReleaseDiffReason = "value" | "pin" | "key" | "kind" | "content_type";
export type ReleaseDiffValueState =
  | "present"
  | "omitted_size"
  | "omitted_unchanged"
  /** The request used values=0; the value exists and can be fetched. */
  | "omitted_request"
  | "secret"
  | "unavailable";

export interface ReleaseDiffSide {
  namespace: NamespaceRef;
  name: string;
  version: number;
  schema_version: number;
  digest: string;
  created_by: string;
  created_at_unix_ms: number;
  current: boolean;
  previous: boolean;
  /** 0 unless current. */
  activation_revision: number;
  /** The track's previous label at read time; 0 when none. */
  previous_version: number;
}

export interface ReleaseDiffPin {
  ref: ResourceReference;
  version: number;
  content_type: string;
  /** "" for secrets. */
  parameter_digest: string;
  /** The entry's captured metadata. */
  metadata_json: string;
  /** Author of that resource version ("" when unavailable). */
  created_by: string;
  created_at_unix_ms: number;
  value_state: ReleaseDiffValueState;
  /** Parameters only, only when value_state === "present". */
  value?: string;
  /** Size of the stored value, even when omitted. */
  value_bytes: number;
  // Secrets only.
  secret_state?: SecretVersionState;
  bound?: boolean;
  expires_at_unix_ms?: number;
}

export interface ReleaseDiffRow {
  alias: string;
  /** The `to` side's kind, or `from` when removed. */
  kind: ReleaseEntryKind;
  change: ReleaseDiffChange;
  /** Empty for unchanged/added/removed. */
  reasons: ReleaseDiffReason[];
  from?: ReleaseDiffPin;
  to?: ReleaseDiffPin;
}

export interface ReleaseDiffCounts {
  added: number;
  removed: number;
  changed: number;
  unchanged: number;
  secrets_changed: number;
  attention: number;
}

export interface ReleaseDiffResponse {
  from: ReleaseDiffSide;
  to: ReleaseDiffSide;
  /** No row has change !== "unchanged". */
  identical: boolean;
  /** from.schema_version !== to.schema_version. */
  schema_changed: boolean;
  /** Namespaces differ. */
  cross_environment: boolean;
  counts: ReleaseDiffCounts;
  /** Sorted by alias. */
  rows: ReleaseDiffRow[];
  /** 262144 */
  value_cap_bytes: number;
  /** false when values=0 */
  values_included: boolean;
}
