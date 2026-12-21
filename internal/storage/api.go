// Package storage persists all parameter-store state in SQLite.
//
// This file is the CONTRACT between the storage implementation and the rest
// of the service. The implementation lives in this package as *SQLStore and
// must satisfy Store. Storage never sees plaintext secrets or key material:
// it stores ciphertext, wrapped DEKs, and token hashes only. All multi-step
// operations documented as atomic must run in a single SQLite transaction.
//
// Resources are addressed by domain.Ref (namespace + relative key), never by a
// parsed path string. A parameter or secret lives inside a namespace, which
// must already exist (the namespace_id foreign key requires it); operations
// against a missing namespace return domain.ErrNotFound naming it.
//
// Times are persisted as RFC3339Nano UTC strings. Page tokens are opaque
// strings produced and consumed only by this package ("" = first page).
package storage

import (
	"context"
	"errors"
	"time"

	"github.com/Suhaibinator/kms/internal/domain"
)

// ErrPurgeCleanupPending means the logical purge, its change-log entry, and
// its audit event committed, but SQLite could not yet truncate every WAL frame
// that may contain the pre-purge bytes. Callers must not report rollback or
// retry the purge with the binding key; opening the database again retries the
// artifact cleanup before the store is returned for use. The affected SQLStore
// is closed and cannot serve further requests until it is reopened.
var ErrPurgeCleanupPending = errors.New("secret purge committed; database artifact cleanup is pending")

// ErrRequiredAuditUnavailable identifies a failed audit insert that caused a
// mutation transaction to roll back, including external mTLS opt-in changes.
// Core counts the failure and maps it to a fixed failed-precondition response
// without exposing the underlying database error.
var ErrRequiredAuditUnavailable = errors.New("required binding audit unavailable")

// DestructiveKind identifies the resource a DestructiveMutation removes.
type DestructiveKind string

const (
	DestructiveParameter     DestructiveKind = "parameter"
	DestructiveSecret        DestructiveKind = "secret"
	DestructiveSecretVersion DestructiveKind = "secret_version"
	DestructiveNamespace     DestructiveKind = "namespace"
	DestructivePolicy        DestructiveKind = "policy"
	DestructiveApplication   DestructiveKind = "application"
)

// DestructiveMutation names one irreversible removal for DeleteWithAudit.
type DestructiveMutation struct {
	Kind    DestructiveKind
	Ref     domain.Ref // parameter, secret, secret_version; namespace uses Ref.NS only
	Version uint64     // secret_version
	Name    string     // policy, application
}

// SecretRecord is the secret-level row.
type SecretRecord struct {
	ID  int64
	Ref domain.Ref
	// Bound is the live protection state of the version selected by current.
	// Exact-version authorization must use SecretVersionRecord.Bound instead.
	Bound       bool
	ContentType string
	Metadata    string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	Labels      map[string]uint64
}

// SecretVersionRecord is one stored secret version including ciphertext and
// wrapping metadata. Ciphertext, EncryptedDEK, and Nonce are nil for
// destroyed versions.
type SecretVersionRecord struct {
	ID       int64
	SecretID int64
	Version  uint64
	// ContentType and the protection flags describe this exact version.
	// SecretRecord carries the current-version summary for listing and the
	// secret-level token hash, but must not authorize a historical version.
	ContentType    string
	Bound          bool
	Ciphertext     []byte
	EncryptedDEK   []byte
	KEKID          string
	WrapMode       string // domain.WrapModeStandard | domain.WrapModeBindingKey
	BindingKeySalt []byte // HKDF salt for bound versions, else nil
	Algorithm      string
	Nonce          []byte
	AAD            string
	State          string
	CreatedBy      string
	CreatedAt      time.Time
	DestroyedAt    time.Time
	ExpiresAt      time.Time
	Metadata       string
}

// EncryptedPayload is what the service layer produces for a new secret
// version. The storage layer persists it verbatim. AAD is produced in the
// service layer (it binds env/app/key/version) and stored opaque here.
type EncryptedPayload struct {
	Ciphertext     []byte
	EncryptedDEK   []byte
	KEKID          string
	WrapMode       string
	BindingKeySalt []byte
	Algorithm      string
	Nonce          []byte
	AAD            string
}

// SecretBindingTestFunc proves that a caller-held binding key can open one
// persisted version. The key itself remains entirely above storage. The
// callback must be pure computation: no I/O and no calls into storage.
type SecretBindingTestFunc func(SecretVersionRecord) error

// SecretBindingCASGuard binds a destructive version-set operation to an exact
// prior preview. Both fields are required and the versions must be non-empty,
// positive, sorted, and unique.
type SecretBindingCASGuard struct {
	ExpectedRevision         uint64
	ExpectedAffectedVersions []uint64
}

// SecretBindingResult is returned by binding-cohort operations.
// AffectedVersions is always non-empty, sorted, and unique on success.
type SecretBindingResult struct {
	AnchorVersion    uint64
	AffectedVersions []uint64
	Revision         uint64
}

// MaxSecretBindingCohortVersions caps the exact version set returned by a
// cohort operation. Discovery may test one adjacent matching version to prove
// the cohort exceeds this limit, then fails without returning a partial set.
const MaxSecretBindingCohortVersions = 128

// SecretVersionTransitionKind identifies a protection transition. Each
// transition clones the current source into one new immutable version.
type SecretVersionTransitionKind string

const (
	SecretTransitionBind   SecretVersionTransitionKind = "bind"
	SecretTransitionUnbind SecretVersionTransitionKind = "unbind"
	SecretTransitionRotate SecretVersionTransitionKind = "rotate_binding_key"
)

// SecretVersionTransitionParams describes an atomic protection transition.
// Encrypt is invoked inside the write transaction after the current-version
// guard is checked and receives an isolated copy of the source row plus the
// allocated high-water version. It must fully decrypt and re-encrypt the value.
type SecretVersionTransitionParams struct {
	Ref                    domain.Ref
	ExpectedCurrentVersion uint64
	Kind                   SecretVersionTransitionKind
	CreatedBy              string
	Encrypt                func(source SecretVersionRecord, newVersion uint64) (EncryptedPayload, error)
	Audit                  SecretBindingAudit
}

// SecretVersionTransitionResult reports the label movement produced by a
// protection transition.
type SecretVersionTransitionResult struct {
	CurrentVersion  uint64
	PreviousVersion uint64
	Revision        uint64
}

// SecretVersionSetResult is used by previewed destructive set operations.
// AffectedVersions is always sorted and unique.
type SecretVersionSetResult struct {
	AffectedVersions []uint64
	Revision         uint64
}

// SecretBindingAudit is the deliberately narrow request context storage
// accepts for a binding mutation. Storage supplies the fixed
// event/resource/decision and sanitized metadata, so the operation's binding
// key fields cannot enter the durable audit row.
type SecretBindingAudit struct {
	ActorIdentity string
	ActorType     string
	SourceIP      string
	UserAgent     string
	RequestID     string
	CreatedAt     time.Time
}

// SecretBindingPurgeAudit preserves the descriptive purge API name while all
// binding mutations share the same narrow, credential-free audit envelope.
type SecretBindingPurgeAudit = SecretBindingAudit

// SecretWriteExpectation guards creation and delete/recreate races atomically.
type SecretWriteExpectation struct {
	Exists bool
	// ID prevents a delete/recreate cycle from matching the original row.
	ID int64
}

// CreateSecretParams describes a new secret version write.
//
// Encrypt is called exactly once, inside the write transaction, with the
// version number the new version will receive (the AAD binds it). It must be
// pure computation — no I/O, no calls back into storage.
type CreateSecretParams struct {
	Ref         domain.Ref
	ContentType string
	Metadata    string
	CreatedBy   string
	Bound       bool
	// Expected, when non-nil, is checked atomically before any secret state is
	// changed or Encrypt is called. A mismatch returns domain.ErrAborted.
	Expected  *SecretWriteExpectation
	ExpiresAt time.Time // zero = never
	Encrypt   func(version uint64) (EncryptedPayload, error)
}

// CreateIdentityParams describes a new identity. TokenHash may be nil for a
// cert-only identity; Namespace may be nil for an unbound admin/tooling
// identity. A non-nil Namespace must already exist.
type CreateIdentityParams struct {
	Name      string
	Kind      string // domain.IdentityKindClient | domain.IdentityKindAdmin
	TokenHash []byte
	Namespace *domain.NamespaceRef
	// Cert, when non-nil, is inserted in the same transaction as the identity.
	// This makes first-certificate issuance atomic and retry-safe.
	Cert *domain.IdentityCert
	// ExternalMTLS opts a client into external issuer mappings. Registration
	// requires the admin's identity.write audit and issues no local credentials.
	ExternalMTLS bool
	Audit        *domain.AuditEvent
}

// Validate checks credential eligibility and the audit required on external
// registration before a store changes any state.
func (p CreateIdentityParams) Validate() error {
	if p.ExternalMTLS {
		if p.Kind != domain.IdentityKindClient || p.TokenHash != nil || p.Cert != nil {
			return domain.Errorf(domain.ErrInvalidArgument, "external mTLS registration requires a client without local credentials")
		}
		if p.Audit == nil {
			return ErrRequiredAuditUnavailable
		}
	}
	if p.Audit != nil {
		return ValidateIdentityAudit(p.Name, *p.Audit)
	}
	return nil
}

// ValidateIdentityAudit requires an allow event for the identity being changed.
func ValidateIdentityAudit(name string, audit domain.AuditEvent) error {
	if audit.EventType != "identity.write" || audit.ResourceType != domain.ResourceIdentity ||
		audit.ResourceKey != name || audit.Decision != "allow" || audit.ActorIdentity == "" {
		return ErrRequiredAuditUnavailable
	}
	return nil
}

// CAKeyRecord is one built-in CA key. Private key material is envelope-encrypted
// under a KEK; the storage layer never sees plaintext. CertPEM is public.
type CAKeyRecord struct {
	ID           string
	CertPEM      string
	EncryptedKey []byte
	EncryptedDEK []byte
	KEKID        string
	State        string // domain.KeyStateActive | domain.KeyStateRetired
	CreatedAt    time.Time
}

// IdentityCertRecord is an issued certificate joined to its owning identity —
// everything the auth interceptor needs to accept or reject a presented client
// certificate (revocation, expiry, and identity-disabled are all checked here).
type IdentityCertRecord struct {
	Cert             domain.IdentityCert
	IdentityName     string
	IdentityDisabled bool
}

// ListPage bundles pagination inputs.
type ListPage struct {
	Limit int    // implementation clamps to [1, 1000]; 0 means default (100)
	Token string // "" = first page
	// DepartedBefore, when set, makes ListReleaseAcknowledgements omit
	// disconnected, unpinned rows whose disconnect is older than this time:
	// a restarted process never resumes its session, so such rows are retained
	// only for a late reconnect and are not part of the live fleet.
	DepartedBefore time.Time
}

// ApplicationStore is the application-first management surface. It remains a
// separate capability so small test stores and data-plane-only integrations do
// not need to implement admin dashboard aggregation.
type ApplicationStore interface {
	EnsureApplication(ctx context.Context, name, createdBy string) (domain.Application, error)
	CreateApplication(ctx context.Context, app domain.Application) (domain.Application, error)
	CreateApplicationWithSchema(ctx context.Context, app domain.Application, schema domain.ConfigurationSchema) (domain.Application, domain.ConfigurationSchema, error)
	GetApplication(ctx context.Context, name string) (domain.Application, error)
	AdoptApplicationContract(ctx context.Context, name string, contract []domain.ApplicationContractField) (domain.Application, error)
	UpdateApplication(ctx context.Context, app domain.Application) (domain.Application, error)
	DeleteApplication(ctx context.Context, name string) error
	ArchiveApplication(ctx context.Context, name, actor string) (domain.Application, error)
	UnarchiveApplication(ctx context.Context, name string) (domain.Application, error)
	ListApplications(ctx context.Context, page ListPage, archived ApplicationArchiveFilter) ([]domain.Application, string, error)
	ListApplicationNamespaces(ctx context.Context, app string) ([]domain.Namespace, error)
}

type ApplicationArchiveFilter string

const (
	ApplicationsActiveOnly   ApplicationArchiveFilter = "exclude"
	ApplicationsIncludeAll   ApplicationArchiveFilter = "include"
	ApplicationsArchivedOnly ApplicationArchiveFilter = "only"
)

// Store is everything the service layer needs from persistence.
type Store interface {
	// --- lifecycle -------------------------------------------------------

	// Ping verifies the database is reachable.
	Ping(ctx context.Context) error
	// Close closes the underlying database.
	Close() error
	// Backup writes a consistent online backup to destPath (VACUUM INTO).
	Backup(ctx context.Context, destPath string) error

	// --- key metadata ----------------------------------------------------

	InsertKeyMetadata(ctx context.Context, km domain.KeyMetadata) error
	GetKeyMetadata(ctx context.Context, id string) (domain.KeyMetadata, error)
	ListKeyMetadata(ctx context.Context) ([]domain.KeyMetadata, error)
	// ActiveKeyMetadata returns the single key with state "active".
	// domain.ErrNotFound when none exists (fresh database).
	ActiveKeyMetadata(ctx context.Context) (domain.KeyMetadata, error)
	SetKeyState(ctx context.Context, id, state string) error

	// RotateKEK atomically (single transaction): inserts newKM with state
	// "active", marks every other key "retired", rewraps every non-destroyed
	// secret version via rewrapSecret, and rewraps every CA key (active and
	// retired) via rewrapCA, storing each returned encrypted DEK with kek_id =
	// newKM.ID. Both callbacks must be pure computation (no I/O, no storage
	// calls). Returns the number of secret versions and CA keys rewrapped. On
	// any error the database is unchanged.
	RotateKEK(ctx context.Context, newKM domain.KeyMetadata,
		rewrapSecret func(rec SecretVersionRecord) (newEncryptedDEK []byte, err error),
		rewrapCA func(rec CAKeyRecord) (newEncryptedDEK []byte, err error)) (secretsRewrapped, caRewrapped int, err error)

	// --- namespaces ------------------------------------------------------

	CreateNamespace(ctx context.Context, ns domain.Namespace) (domain.Namespace, error)
	GetNamespace(ctx context.Context, ref domain.NamespaceRef) (domain.Namespace, error)
	// UpdateNamespace replaces the description and the allowed auth-method set
	// (full replace). domain.ErrNotFound when the namespace is absent.
	UpdateNamespace(ctx context.Context, ref domain.NamespaceRef, description string, methods []domain.AuthMethod) (domain.Namespace, error)
	// DeleteNamespace removes an empty namespace. Verified in the same
	// transaction: any remaining parameter, secret, or bound identity yields
	// domain.ErrFailedPrecondition.
	DeleteNamespace(ctx context.Context, ref domain.NamespaceRef) error
	// ListNamespaces returns namespaces ordered by (env, app), each carrying its
	// parameter and secret counts.
	ListNamespaces(ctx context.Context, page ListPage) ([]domain.Namespace, string, error)

	// --- parameters ------------------------------------------------------

	// PutParameter atomically upserts the parameter in its namespace, appends an
	// immutable version, moves labels (current -> new, previous -> old current),
	// and appends a change-log entry. Returns the new version and revision.
	PutParameter(ctx context.Context, ref domain.Ref, value, contentType, metadata, createdBy string) (version, revision uint64, err error)

	// GetParameter resolves version (>0) or label (default "current").
	GetParameter(ctx context.Context, ref domain.Ref, version uint64, label string) (domain.Parameter, error)
	GetParameterInfo(ctx context.Context, ref domain.Ref) (domain.ParameterInfo, error)
	// ListParameters returns each parameter in ns matching keyPrefix at its
	// "current" label, ordered by key.
	ListParameters(ctx context.Context, ns domain.NamespaceRef, keyPrefix string, page ListPage) ([]domain.Parameter, string, error)
	// DeleteParameter removes the parameter and all versions, and appends a
	// change-log entry. Returns the revision.
	DeleteParameter(ctx context.Context, ref domain.Ref) (uint64, error)

	// --- secrets ---------------------------------------------------------

	// CreateSecretVersion atomically creates/updates the secret row, assigns
	// the next version number, invokes p.Encrypt(version), stores the
	// payload, moves labels, and appends a metadata-only change-log entry.
	// Bound and unbound versions may freely alternate. Fails with
	// domain.ErrAborted if p.Expected no longer matches the secret row.
	CreateSecretVersion(ctx context.Context, p CreateSecretParams) (version, revision uint64, err error)

	// TransitionSecretVersion atomically verifies the current-version guard,
	// clones the current source into one new high-water version with a fully new
	// encrypted payload, moves current/previous, and appends its change and audit.
	TransitionSecretVersion(ctx context.Context, p SecretVersionTransitionParams) (SecretVersionTransitionResult, error)

	// PreviewSecretBindingCohort discovers the contiguous cohort around anchor
	// (0 = current) and returns the coherent global storage revision.
	PreviewSecretBindingCohort(ctx context.Context, ref domain.Ref, anchor uint64, test SecretBindingTestFunc) (SecretBindingResult, error)
	// PurgeSecretBindingCohort rediscovers the cohort and CAS-checks the required
	// paired preview guard against that exact preview,
	// writes minimal tombstones, and appends its changelog and allow-audit rows
	// in the same transaction. It intentionally bypasses release-pin guards.
	// Success also requires a verified WAL truncate. If external use blocks that
	// post-commit cleanup, the populated result and ErrPurgeCleanupPending are
	// returned: the logical purge is durable and must not be retried with the key.
	PurgeSecretBindingCohort(ctx context.Context, ref domain.Ref, anchor uint64, guard SecretBindingCASGuard, test SecretBindingTestFunc, audit SecretBindingPurgeAudit) (SecretBindingResult, error)
	// PreviewSecretUnboundVersions returns every non-destroyed unbound version.
	PreviewSecretUnboundVersions(ctx context.Context, ref domain.Ref) (SecretVersionSetResult, error)
	// PurgeSecretUnboundVersions requires an exact preview guard and securely
	// tombstones that set while intentionally bypassing release-pin guards.
	PurgeSecretUnboundVersions(ctx context.Context, ref domain.Ref, expectedRevision uint64, expectedAffectedVersions []uint64, audit SecretBindingPurgeAudit) (SecretVersionSetResult, error)

	GetSecretRecord(ctx context.Context, ref domain.Ref) (SecretRecord, error)
	// GetSecretVersion resolves version (>0) or label (default "current") and
	// returns both the secret row and the version row.
	GetSecretVersion(ctx context.Context, ref domain.Ref, version uint64, label string) (SecretRecord, SecretVersionRecord, error)
	GetSecretInfo(ctx context.Context, ref domain.Ref) (domain.Secret, error)
	// GetSecretVersionInfo returns metadata for one version selected by number
	// or label. Label resolution and metadata must share a snapshot; implementations
	// must not load ciphertext or unrelated versions or labels.
	GetSecretVersionInfo(ctx context.Context, ref domain.Ref, version uint64, label string) (domain.Secret, error)
	ListSecrets(ctx context.Context, ns domain.NamespaceRef, keyPrefix string, page ListPage) ([]domain.Secret, string, error)
	DeleteSecret(ctx context.Context, ref domain.Ref) (uint64, error)

	// SetSecretVersionState enables/disables version (0 = all non-destroyed
	// versions). Destroyed versions are never resurrected. Appends a
	// change-log entry (disable/enable). Returns the revision.
	SetSecretVersionState(ctx context.Context, ref domain.Ref, version uint64, state string) (uint64, error)

	// DestroySecretVersion irreversibly nulls ciphertext, encrypted DEK, and
	// nonce, sets state destroyed + destroyed_at, appends a change-log entry.
	DestroySecretVersion(ctx context.Context, ref domain.Ref, version uint64) (uint64, error)

	// PromoteSecretVersion atomically points "current" at version and
	// "previous" at the old current (if different). The target version must
	// exist and be enabled. Appends a change-log entry (promote).
	PromoteSecretVersion(ctx context.Context, ref domain.Ref, version uint64) (current, previous, revision uint64, err error)

	// --- identities ------------------------------------------------------

	CreateIdentity(ctx context.Context, params CreateIdentityParams) (domain.Identity, error)
	// GetIdentityByTokenHash returns the identity whose token hash matches. It
	// only matches identities that carry a token hash (cert-only identities are
	// never returned); certs are omitted (hot auth path).
	GetIdentityByTokenHash(ctx context.Context, tokenHash []byte) (domain.Identity, error)
	// GetIdentityForAuth loads the current identity and namespace binding by
	// name without fetching certificate summaries.
	GetIdentityForAuth(ctx context.Context, name string) (domain.Identity, error)
	// GetIdentityByName returns the identity including its issued certificate
	// summaries and namespace binding (admin-facing view).
	GetIdentityByName(ctx context.Context, name string) (domain.Identity, error)
	ListIdentities(ctx context.Context, page ListPage) ([]domain.Identity, string, error)
	SetIdentityDisabled(ctx context.Context, name string, disabled bool) error
	// SetIdentityExternalMTLS commits the client's opt-in and the admin's
	// identity.write audit row together.
	SetIdentityExternalMTLS(ctx context.Context, name string, enabled bool, audit domain.AuditEvent) error
	// UpdateIdentityTokenHash replaces an identity's token hash (nil clears it).
	UpdateIdentityTokenHash(ctx context.Context, name string, tokenHash []byte) error

	// --- built-in CA / client certificates -------------------------------

	// InsertCAKey stores a CA key as active and retires every other CA key in
	// the same transaction (retire-on-rotate).
	InsertCAKey(ctx context.Context, ca CAKeyRecord) error
	// ActiveCAKey returns the single active CA key; domain.ErrNotFound before
	// the CA has been generated.
	ActiveCAKey(ctx context.Context) (CAKeyRecord, error)

	// InsertIdentityCert records a certificate issued to identityName (which
	// must exist).
	InsertIdentityCert(ctx context.Context, identityName string, cert domain.IdentityCert) error
	// ListIdentityCerts returns every certificate issued to identityName.
	ListIdentityCerts(ctx context.Context, identityName string) ([]domain.IdentityCert, error)
	// GetIdentityCertBySerial returns the certificate joined to its owning
	// identity's name and disabled flag. domain.ErrNotFound for unknown serials.
	GetIdentityCertBySerial(ctx context.Context, serial string) (IdentityCertRecord, error)
	// RevokeIdentityCert marks a certificate revoked (idempotent).
	RevokeIdentityCert(ctx context.Context, serial string) error

	// --- policies --------------------------------------------------------

	CreatePolicy(ctx context.Context, p domain.Policy) (domain.Policy, error)
	UpdatePolicy(ctx context.Context, p domain.Policy) (domain.Policy, error)
	DeletePolicy(ctx context.Context, name string) error
	ListPolicies(ctx context.Context, page ListPage) ([]domain.Policy, string, error)
	// PoliciesForSubject returns all policies whose subject is the given
	// identity name or "*".
	PoliciesForSubject(ctx context.Context, subject string) ([]domain.Policy, error)

	// --- destructive mutations -------------------------------------------

	// DeleteWithAudit applies m and inserts audit in ONE transaction, so a
	// removal can never commit without its audit row: if the audit insert fails
	// the mutation rolls back and ErrRequiredAuditUnavailable is returned. The
	// mutation's own refusals (not found, non-empty namespace, protected release
	// reference) are returned unchanged. Returns the change-log revision for
	// parameter and secret kinds and 0 for namespace, policy and application,
	// which have no change-log entry.
	DeleteWithAudit(ctx context.Context, m DestructiveMutation, audit domain.AuditEvent) (uint64, error)

	// --- audit -----------------------------------------------------------

	AppendAudit(ctx context.Context, ev domain.AuditEvent) error
	ListAudit(ctx context.Context, f domain.AuditFilter, page ListPage) ([]domain.AuditEvent, string, error)

	// --- change log / revisions ------------------------------------------

	// CurrentRevision returns the latest assigned revision (0 on fresh DB).
	CurrentRevision(ctx context.Context) (uint64, error)
	// OldestRetainedRevision returns the smallest revision still in the
	// change log, or 0 when the log is empty.
	OldestRetainedRevision(ctx context.Context) (uint64, error)
	// ListChangesSince returns entries with revision > since, ascending,
	// up to limit.
	ListChangesSince(ctx context.Context, since uint64, limit int) ([]domain.ChangeLogEntry, error)
	// PruneChangeLogThrough applies the age and row limits only to revisions
	// at or below through. The hub must dispatch newer rows before pruning them.
	PruneChangeLogThrough(ctx context.Context, keepDuration time.Duration, maxRows int, through uint64) (int, error)
	// SnapshotParameters returns, in one consistent read transaction, the
	// current revision and the "current" value of every parameter in the given
	// namespaces (WHERE namespace_id IN (...)). Authorization is namespace-level,
	// so the snapshot is the whole authorized namespace.
	SnapshotParameters(ctx context.Context, namespaces []domain.NamespaceRef) ([]domain.Parameter, uint64, error)
}

// ParameterCreateStore supports an atomic create-only parameter write. Implementations
// must reject an existing key without modifying any metadata, version, label, or change log.
type ParameterCreateStore interface {
	CreateParameter(ctx context.Context, ref domain.Ref, value, contentType, metadata, createdBy string) (version, revision uint64, err error)
}

// ParameterMetadataPreservingStore supports value-only writes that copy the
// parameter's current metadata into the new version in the same transaction.
type ParameterMetadataPreservingStore interface {
	PutParameterPreservingMetadata(ctx context.Context, ref domain.Ref, value, contentType, createdBy string) (version, revision uint64, err error)
}
