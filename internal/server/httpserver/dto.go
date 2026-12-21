package httpserver

import (
	"time"

	"github.com/Suhaibinator/kms/internal/domain"
)

// The DTO types below define the exact JSON field names in docs/http-api.md and
// mirror frontend/lib/types.ts. Resources are addressed by a flattened
// namespace (env, app) plus a relative key; there is no `path` string on the
// wire. Timestamps are Unix milliseconds (*_unix_ms). They are separate from the
// domain types because the wire format omits internal fields.

func unixMS(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func rawJSON(s string) string {
	if s == "" {
		return "{}"
	}
	return s
}

// nonNilLabels guarantees the JSON renders an object rather than null.
func nonNilLabels(m map[string]uint64) map[string]uint64 {
	if m == nil {
		return map[string]uint64{}
	}
	return m
}

// --- namespace reference ---------------------------------------------------

// namespaceRefDTO is the {"env","app"} object nested in identities, whoami, and
// create-identity requests. It is a pointer field so it can serialize as null
// for unbound identities.
type namespaceRefDTO struct {
	Env string `json:"env"`
	App string `json:"app"`
}

func toNamespaceRefDTO(ref *domain.NamespaceRef) *namespaceRefDTO {
	if ref == nil {
		return nil
	}
	return &namespaceRefDTO{Env: ref.Env, App: ref.App}
}

func (d *namespaceRefDTO) toDomain() *domain.NamespaceRef {
	if d == nil {
		return nil
	}
	return &domain.NamespaceRef{Env: d.Env, App: d.App}
}

// --- namespaces ------------------------------------------------------------

type namespaceDTO struct {
	Env                string   `json:"env"`
	App                string   `json:"app"`
	Description        string   `json:"description"`
	AllowedAuthMethods []string `json:"allowed_auth_methods"`
	CreatedBy          string   `json:"created_by"`
	CreatedAtUnixMS    int64    `json:"created_at_unix_ms"`
	ParameterCount     uint64   `json:"parameter_count"`
	SecretCount        uint64   `json:"secret_count"`
	IdentityCount      uint64   `json:"identity_count"`
}

func toNamespaceDTO(n domain.Namespace) namespaceDTO {
	return namespaceDTO{
		Env:                n.Env,
		App:                n.App,
		Description:        n.Description,
		AllowedAuthMethods: authMethodsToStrings(n.AllowedAuthMethods),
		CreatedBy:          n.CreatedBy,
		CreatedAtUnixMS:    unixMS(n.CreatedAt),
		ParameterCount:     n.ParameterCount,
		SecretCount:        n.SecretCount,
		IdentityCount:      n.IdentityCount,
	}
}

// authMethodsToStrings renders the allowed-auth-method set as a non-nil JSON
// array of strings.
func authMethodsToStrings(methods []domain.AuthMethod) []string {
	out := make([]string, 0, len(methods))
	for _, m := range methods {
		out = append(out, string(m))
	}
	return out
}

// authMethodsFromStrings casts the wire strings to domain.AuthMethod without
// validating them; core rejects unknown methods.
func authMethodsFromStrings(methods []string) []domain.AuthMethod {
	if methods == nil {
		return nil
	}
	out := make([]domain.AuthMethod, 0, len(methods))
	for _, m := range methods {
		out = append(out, domain.AuthMethod(m))
	}
	return out
}

// --- applications ---------------------------------------------------------

type applicationDTO struct {
	Name             string                            `json:"name"`
	Description      string                            `json:"description"`
	ReleaseName      string                            `json:"release_name"`
	SchemaVersion    uint64                            `json:"schema_version"`
	Contract         []domain.ApplicationContractField `json:"contract"`
	CreatedBy        string                            `json:"created_by"`
	CreatedAtUnixMS  int64                             `json:"created_at_unix_ms"`
	UpdatedAtUnixMS  int64                             `json:"updated_at_unix_ms"`
	ArchivedAtUnixMS int64                             `json:"archived_at_unix_ms"`
	ArchivedBy       string                            `json:"archived_by"`
	EnvironmentCount uint64                            `json:"environment_count"`
}

func toApplicationDTO(app domain.Application) applicationDTO {
	contract := app.Contract
	if contract == nil {
		contract = []domain.ApplicationContractField{}
	}
	return applicationDTO{Name: app.Name, Description: app.Description, ReleaseName: app.ReleaseName,
		SchemaVersion: app.SchemaVersion, Contract: contract,
		CreatedBy: app.CreatedBy, CreatedAtUnixMS: unixMS(app.CreatedAt), UpdatedAtUnixMS: unixMS(app.UpdatedAt),
		ArchivedAtUnixMS: unixMS(app.ArchivedAt), ArchivedBy: app.ArchivedBy, EnvironmentCount: app.EnvironmentCount}
}

type applicationCellDTO struct {
	Present     bool   `json:"present"`
	Value       string `json:"value,omitempty"`
	ContentType string `json:"content_type"`
	Version     uint64 `json:"version"`
	Bound       bool   `json:"bound,omitempty"`
}

type applicationRowDTO struct {
	Key          string                        `json:"key"`
	Kind         string                        `json:"kind"`
	Environments map[string]applicationCellDTO `json:"environments"`
}

func toApplicationDashboardDTO(d domain.ApplicationDashboard) map[string]any {
	environments := make([]namespaceDTO, 0, len(d.Environments))
	for _, ns := range d.Environments {
		environments = append(environments, toNamespaceDTO(ns))
	}
	return map[string]any{"application": toApplicationDTO(d.Application), "environments": environments, "rows": toApplicationRowDTOs(d.Rows)}
}

func toApplicationRowDTOs(in []domain.ApplicationConfigurationRow) []applicationRowDTO {
	rows := make([]applicationRowDTO, 0, len(in))
	for _, row := range in {
		cells := make(map[string]applicationCellDTO, len(row.Cells))
		for env, cell := range row.Cells {
			cells[env] = applicationCellDTO{Present: cell.Present, Value: cell.Value, ContentType: cell.ContentType, Version: cell.Version, Bound: cell.Bound}
		}
		rows = append(rows, applicationRowDTO{Key: row.Key, Kind: row.Kind, Environments: cells})
	}
	return rows
}

// --- parameters ------------------------------------------------------------

type parameterDTO struct {
	Env             string            `json:"env"`
	App             string            `json:"app"`
	Key             string            `json:"key"`
	Value           string            `json:"value"`
	ContentType     string            `json:"content_type"`
	Version         uint64            `json:"version"`
	MetadataJSON    string            `json:"metadata_json"`
	CreatedBy       string            `json:"created_by"`
	CreatedAtUnixMS int64             `json:"created_at_unix_ms"`
	Labels          map[string]uint64 `json:"labels"`
}

func toParameterDTO(p domain.Parameter) parameterDTO {
	return parameterDTO{
		Env:             p.Ref.NS.Env,
		App:             p.Ref.NS.App,
		Key:             p.Ref.Key,
		Value:           p.Value,
		ContentType:     p.ContentType,
		Version:         p.Version,
		MetadataJSON:    rawJSON(p.Metadata),
		CreatedBy:       p.CreatedBy,
		CreatedAtUnixMS: unixMS(p.CreatedAt),
		Labels:          nonNilLabels(p.Labels),
	}
}

type parameterVersionDTO struct {
	Version         uint64 `json:"version"`
	ContentType     string `json:"content_type"`
	State           string `json:"state"`
	CreatedBy       string `json:"created_by"`
	CreatedAtUnixMS int64  `json:"created_at_unix_ms"`
	MetadataJSON    string `json:"metadata_json"`
}

type parameterInfoDTO struct {
	Env             string                `json:"env"`
	App             string                `json:"app"`
	Key             string                `json:"key"`
	ContentType     string                `json:"content_type"`
	MetadataJSON    string                `json:"metadata_json"`
	CreatedAtUnixMS int64                 `json:"created_at_unix_ms"`
	UpdatedAtUnixMS int64                 `json:"updated_at_unix_ms"`
	Labels          map[string]uint64     `json:"labels"`
	Versions        []parameterVersionDTO `json:"versions"`
}

func toParameterInfoDTO(p domain.ParameterInfo) parameterInfoDTO {
	versions := make([]parameterVersionDTO, 0, len(p.Versions))
	for _, v := range p.Versions {
		versions = append(versions, parameterVersionDTO{
			Version:         v.Version,
			ContentType:     v.ContentType,
			State:           v.State,
			CreatedBy:       v.CreatedBy,
			CreatedAtUnixMS: unixMS(v.CreatedAt),
			MetadataJSON:    rawJSON(v.Metadata),
		})
	}
	return parameterInfoDTO{
		Env:             p.Ref.NS.Env,
		App:             p.Ref.NS.App,
		Key:             p.Ref.Key,
		ContentType:     p.ContentType,
		MetadataJSON:    rawJSON(p.Metadata),
		CreatedAtUnixMS: unixMS(p.CreatedAt),
		UpdatedAtUnixMS: unixMS(p.UpdatedAt),
		Labels:          nonNilLabels(p.Labels),
		Versions:        versions,
	}
}

// --- secrets ---------------------------------------------------------------

type secretVersionDTO struct {
	Version           uint64 `json:"version"`
	State             string `json:"state"`
	Bound             bool   `json:"bound"`
	CreatedBy         string `json:"created_by"`
	CreatedAtUnixMS   int64  `json:"created_at_unix_ms"`
	DestroyedAtUnixMS int64  `json:"destroyed_at_unix_ms"`
	ExpiresAtUnixMS   int64  `json:"expires_at_unix_ms"`
	MetadataJSON      string `json:"metadata_json"`
}

type secretMetadataDTO struct {
	Env             string             `json:"env"`
	App             string             `json:"app"`
	Key             string             `json:"key"`
	ContentType     string             `json:"content_type"`
	Bound           bool               `json:"bound"`
	MetadataJSON    string             `json:"metadata_json"`
	CreatedAtUnixMS int64              `json:"created_at_unix_ms"`
	UpdatedAtUnixMS int64              `json:"updated_at_unix_ms"`
	Labels          map[string]uint64  `json:"labels"`
	Versions        []secretVersionDTO `json:"versions"`
}

func toSecretMetadataDTO(s domain.Secret) secretMetadataDTO {
	versions := make([]secretVersionDTO, 0, len(s.Versions))
	for _, v := range s.Versions {
		versions = append(versions, secretVersionDTO{
			Version:           v.Version,
			State:             v.State,
			Bound:             v.Bound,
			CreatedBy:         v.CreatedBy,
			CreatedAtUnixMS:   unixMS(v.CreatedAt),
			DestroyedAtUnixMS: unixMS(v.DestroyedAt),
			ExpiresAtUnixMS:   unixMS(v.ExpiresAt),
			MetadataJSON:      rawJSON(v.Metadata),
		})
	}
	return secretMetadataDTO{
		Env:             s.Ref.NS.Env,
		App:             s.Ref.NS.App,
		Key:             s.Ref.Key,
		ContentType:     s.ContentType,
		Bound:           s.Bound,
		MetadataJSON:    rawJSON(s.Metadata),
		CreatedAtUnixMS: unixMS(s.CreatedAt),
		UpdatedAtUnixMS: unixMS(s.UpdatedAt),
		Labels:          nonNilLabels(s.Labels),
		Versions:        versions,
	}
}

// --- policies --------------------------------------------------------------

type policyRuleDTO struct {
	Operation string `json:"operation"`
	Env       string `json:"env"`
	App       string `json:"app"`
}

type policyDTO struct {
	Name            string          `json:"name"`
	Subject         string          `json:"subject"`
	Allow           []policyRuleDTO `json:"allow"`
	Deny            []policyRuleDTO `json:"deny"`
	CreatedAtUnixMS int64           `json:"created_at_unix_ms"`
	UpdatedAtUnixMS int64           `json:"updated_at_unix_ms"`
}

func toPolicyDTO(p domain.Policy) policyDTO {
	return policyDTO{
		Name:            p.Name,
		Subject:         p.Subject,
		Allow:           toRuleDTOs(p.Allow),
		Deny:            toRuleDTOs(p.Deny),
		CreatedAtUnixMS: unixMS(p.CreatedAt),
		UpdatedAtUnixMS: unixMS(p.UpdatedAt),
	}
}

func toRuleDTOs(rules []domain.PolicyRule) []policyRuleDTO {
	out := make([]policyRuleDTO, 0, len(rules))
	for _, r := range rules {
		out = append(out, policyRuleDTO{Operation: r.Operation, Env: r.Env, App: r.App})
	}
	return out
}

func (d policyDTO) toDomain() domain.Policy {
	return domain.Policy{
		Name:    d.Name,
		Subject: d.Subject,
		Allow:   fromRuleDTOs(d.Allow),
		Deny:    fromRuleDTOs(d.Deny),
	}
}

func fromRuleDTOs(rules []policyRuleDTO) []domain.PolicyRule {
	out := make([]domain.PolicyRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, domain.PolicyRule{Operation: r.Operation, Env: r.Env, App: r.App})
	}
	return out
}

// --- identities ------------------------------------------------------------

type identityCertDTO struct {
	Serial          string `json:"serial"`
	Fingerprint     string `json:"fingerprint"`
	NotAfterUnixMS  int64  `json:"not_after_unix_ms"`
	RevokedAtUnixMS int64  `json:"revoked_at_unix_ms"`
	CreatedAtUnixMS int64  `json:"created_at_unix_ms"`
}

type identityDTO struct {
	Name            string            `json:"name"`
	Kind            string            `json:"kind"`
	Disabled        bool              `json:"disabled"`
	CreatedAtUnixMS int64             `json:"created_at_unix_ms"`
	Namespace       *namespaceRefDTO  `json:"namespace"`
	HasToken        bool              `json:"has_token"`
	ExternalMTLS    bool              `json:"external_mtls"`
	Certs           []identityCertDTO `json:"certs"`
}

func toIdentityDTO(id domain.Identity) identityDTO {
	certs := make([]identityCertDTO, 0, len(id.Certs))
	for _, c := range id.Certs {
		certs = append(certs, identityCertDTO{
			Serial:          c.Serial,
			Fingerprint:     c.Fingerprint,
			NotAfterUnixMS:  unixMS(c.NotAfter),
			RevokedAtUnixMS: unixMS(c.RevokedAt),
			CreatedAtUnixMS: unixMS(c.CreatedAt),
		})
	}
	return identityDTO{
		Name:            id.Name,
		Kind:            id.Kind,
		Disabled:        id.Disabled,
		CreatedAtUnixMS: unixMS(id.CreatedAt),
		Namespace:       toNamespaceRefDTO(id.Namespace),
		HasToken:        id.HasToken,
		ExternalMTLS:    id.ExternalMTLS,
		Certs:           certs,
	}
}

// certBundleDTO is the one-time PEM bundle returned when a client certificate
// is issued. The private key is shown exactly once and never stored.
type certBundleDTO struct {
	CertPEM        string `json:"cert_pem"`
	KeyPEM         string `json:"key_pem"`
	Serial         string `json:"serial"`
	NotAfterUnixMS int64  `json:"not_after_unix_ms"`
}

// --- audit -----------------------------------------------------------------

type auditEventDTO struct {
	ID                  int64  `json:"id"`
	EventType           string `json:"event_type"`
	ActorIdentity       string `json:"actor_identity"`
	ActorType           string `json:"actor_type"`
	ResourceType        string `json:"resource_type"`
	ResourceEnv         string `json:"resource_env"`
	ResourceApp         string `json:"resource_app"`
	ResourceKey         string `json:"resource_key"`
	ResourceVersion     uint64 `json:"resource_version"`
	ResourceNamespaceID int64  `json:"resource_namespace_id"`
	Decision            string `json:"decision"`
	SourceIP            string `json:"source_ip"`
	UserAgent           string `json:"user_agent"`
	RequestID           string `json:"request_id"`
	CreatedAtUnixMS     int64  `json:"created_at_unix_ms"`
	MetadataJSON        string `json:"metadata_json"`
}

func toAuditEventDTO(e domain.AuditEvent) auditEventDTO {
	return auditEventDTO{
		ID:                  e.ID,
		EventType:           e.EventType,
		ActorIdentity:       e.ActorIdentity,
		ActorType:           e.ActorType,
		ResourceType:        e.ResourceType,
		ResourceEnv:         e.ResourceEnv,
		ResourceApp:         e.ResourceApp,
		ResourceKey:         e.ResourceKey,
		ResourceVersion:     e.ResourceVersion,
		ResourceNamespaceID: e.ResourceNamespaceID,
		Decision:            e.Decision,
		SourceIP:            e.SourceIP,
		UserAgent:           e.UserAgent,
		RequestID:           e.RequestID,
		CreatedAtUnixMS:     unixMS(e.CreatedAt),
		MetadataJSON:        rawJSON(e.Metadata),
	}
}

// --- subscribers -----------------------------------------------------------

type subscriberDTO struct {
	SessionID           string                 `json:"session_id,omitempty"`
	Effective           *subscriberInstanceDTO `json:"effective,omitempty"`
	ReleaseName         string                 `json:"release_name,omitempty"`
	SchemaVersion       uint64                 `json:"schema_version,omitempty"`
	ReleaseState        string                 `json:"release_state,omitempty"`
	ReleaseVersion      uint64                 `json:"release_version,omitempty"`
	ReleaseRevision     uint64                 `json:"release_revision,omitempty"`
	ClientName          string                 `json:"client_name"`
	InstanceID          string                 `json:"instance_id"`
	Identity            string                 `json:"identity"`
	Namespaces          []namespaceRefDTO      `json:"namespaces"`
	RemoteAddr          string                 `json:"remote_addr"`
	ConnectedAtUnixMS   int64                  `json:"connected_at_unix_ms"`
	LastHeartbeatUnixMS int64                  `json:"last_heartbeat_unix_ms"`
	LastAckedRevision   uint64                 `json:"last_acked_revision"`
}

func toSubscriberDTO(s domain.Subscriber) subscriberDTO {
	var effective *subscriberInstanceDTO
	if s.Effective != nil {
		dto := toSubscriberInstanceDTO(*s.Effective)
		effective = &dto
	}
	namespaces := make([]namespaceRefDTO, 0, len(s.Namespaces))
	for _, ns := range s.Namespaces {
		namespaces = append(namespaces, namespaceRefDTO{Env: ns.Env, App: ns.App})
	}
	return subscriberDTO{
		SessionID: s.SessionID, Effective: effective,
		ReleaseName: s.ReleaseName, SchemaVersion: s.SchemaVersion, ReleaseState: s.ReleaseState, ReleaseVersion: s.ReleaseVersion, ReleaseRevision: s.ReleaseRevision,
		ClientName:          s.ClientName,
		InstanceID:          s.InstanceID,
		Identity:            s.Identity,
		Namespaces:          namespaces,
		RemoteAddr:          s.RemoteAddr,
		ConnectedAtUnixMS:   unixMS(s.ConnectedAt),
		LastHeartbeatUnixMS: unixMS(s.LastHeartbeat),
		LastAckedRevision:   s.LastAckedRevision,
	}
}

// --- configuration releases ----------------------------------------------

type resourceRefDTO struct {
	Namespace namespaceRefDTO `json:"namespace"`
	Key       string          `json:"key"`
}

func refDTO(ref domain.Ref) resourceRefDTO {
	return resourceRefDTO{Namespace: namespaceRefDTO{Env: ref.NS.Env, App: ref.NS.App}, Key: ref.Key}
}

func (r resourceRefDTO) toDomain(defaultNS domain.NamespaceRef) domain.Ref {
	ns := domain.NamespaceRef{Env: r.Namespace.Env, App: r.Namespace.App}
	if ns.Env == "" && ns.App == "" {
		ns = defaultNS
	}
	return domain.Ref{NS: ns, Key: r.Key}
}

type releaseEntryDTO struct {
	Alias           string         `json:"alias"`
	Kind            string         `json:"kind"`
	Ref             resourceRefDTO `json:"ref"`
	Version         uint64         `json:"version"`
	ContentType     string         `json:"content_type"`
	MetadataJSON    string         `json:"metadata_json"`
	ParameterDigest string         `json:"parameter_digest"`
}

type releaseDTO struct {
	Namespace       namespaceRefDTO   `json:"namespace"`
	Name            string            `json:"name"`
	Version         uint64            `json:"version"`
	SchemaVersion   uint64            `json:"schema_version"`
	Entries         []releaseEntryDTO `json:"entries"`
	Digest          string            `json:"digest"`
	MetadataJSON    string            `json:"metadata_json"`
	CreatedBy       string            `json:"created_by"`
	CreatedAtUnixMS int64             `json:"created_at_unix_ms"`
}

func toReleaseDTO(r domain.ConfigurationRelease) releaseDTO {
	entries := make([]releaseEntryDTO, 0, len(r.Entries))
	for _, e := range r.Entries {
		entries = append(entries, releaseEntryDTO{
			Alias: e.Alias, Kind: e.Kind, Ref: refDTO(e.Ref), Version: e.Version,
			ContentType: e.ContentType, MetadataJSON: rawJSON(e.Metadata),
			ParameterDigest: e.ParameterDigest,
		})
	}
	return releaseDTO{
		Namespace: namespaceRefDTO{Env: r.Namespace.Env, App: r.Namespace.App},
		Name:      r.Name, Version: r.Version, SchemaVersion: r.SchemaVersion,
		Entries: entries, Digest: r.Digest, MetadataJSON: rawJSON(r.Metadata),
		CreatedBy: r.CreatedBy, CreatedAtUnixMS: unixMS(r.CreatedAt),
	}
}

type releaseSelectorDTO struct {
	Alias   string         `json:"alias"`
	Kind    string         `json:"kind"`
	Ref     resourceRefDTO `json:"ref"`
	Version uint64         `json:"version"`
	Label   string         `json:"label"`
}

type createReleaseDTO struct {
	Namespace     namespaceRefDTO      `json:"namespace"`
	Name          string               `json:"name"`
	SchemaVersion *uint64              `json:"schema_version"`
	Entries       []releaseSelectorDTO `json:"entries"`
	MetadataJSON  string               `json:"metadata_json"`
}

func (d createReleaseDTO) toDomain() domain.CreateConfigurationReleaseInput {
	ns := domain.NamespaceRef{Env: d.Namespace.Env, App: d.Namespace.App}
	entries := make([]domain.ReleaseEntrySelector, 0, len(d.Entries))
	for _, e := range d.Entries {
		entries = append(entries, domain.ReleaseEntrySelector{
			Alias: e.Alias, Kind: e.Kind, Ref: e.Ref.toDomain(ns), Version: e.Version, Label: e.Label,
		})
	}
	return domain.CreateConfigurationReleaseInput{
		Namespace: ns, Name: d.Name, SchemaVersion: *d.SchemaVersion,
		Entries: entries, Metadata: d.MetadataJSON,
	}
}

type releaseValidationErrorDTO struct {
	Alias           string `json:"alias"`
	Code            string `json:"code"`
	SchemaPointer   string `json:"schema_pointer"`
	Message         string `json:"message"`
	InstancePointer string `json:"instance_pointer,omitempty"`
}

type schemaDTO struct {
	Application     string                             `json:"application"`
	ReleaseName     string                             `json:"release_name"`
	Version         uint64                             `json:"version"`
	SchemaJSON      string                             `json:"schema_json"`
	Digest          string                             `json:"digest"`
	MetadataJSON    string                             `json:"metadata_json"`
	CreatedBy       string                             `json:"created_by"`
	CreatedAtUnixMS int64                              `json:"created_at_unix_ms"`
	Contract        *[]domain.ApplicationContractField `json:"contract,omitzero"`
}

func toSchemaDTO(s domain.ConfigurationSchema) schemaDTO {
	dto := schemaDTO{Application: s.Application, ReleaseName: s.ReleaseName, Version: s.Version, SchemaJSON: s.Schema, Digest: s.Digest,
		MetadataJSON: rawJSON(s.Metadata), CreatedBy: s.CreatedBy, CreatedAtUnixMS: unixMS(s.CreatedAt)}
	if s.Contract != nil {
		contract := make([]domain.ApplicationContractField, len(s.Contract))
		copy(contract, s.Contract)
		dto.Contract = &contract
	}
	return dto
}

type releaseSubscriberDTO struct {
	SessionID             string          `json:"session_id,omitempty"`
	TargetRevision        uint64          `json:"target_revision"`
	PinVersion            uint64          `json:"pin_version"`
	PinRevision           uint64          `json:"pin_revision"`
	PinnedBy              string          `json:"pinned_by"`
	PinnedAt              int64           `json:"pinned_at_unix_ms"`
	LastAppliedVersion    uint64          `json:"last_applied_version"`
	DesiredVersion        uint64          `json:"desired_version"`
	DesiredRevision       uint64          `json:"desired_revision"`
	Namespace             namespaceRefDTO `json:"namespace"`
	ReleaseName           string          `json:"release_name"`
	SchemaVersion         uint64          `json:"schema_version"`
	ClientName            string          `json:"client_name"`
	InstanceID            string          `json:"instance_id"`
	Identity              string          `json:"identity"`
	State                 string          `json:"state"`
	ReleaseVersion        uint64          `json:"release_version"`
	ActivationRevision    uint64          `json:"activation_revision"`
	RejectionCategory     string          `json:"rejection_category"`
	Diagnostic            string          `json:"diagnostic"`
	ClientTimestampUnixMS int64           `json:"client_timestamp_unix_ms"`
	ServerTimestampUnixMS int64           `json:"server_timestamp_unix_ms"`
	Connected             bool            `json:"connected"`
	// AppliedDivergent reports an applied generation that differs from the
	// application's source-owned defaults; DivergentFieldCount is how many
	// fields differ. Both are zero for every non-applied state.
	AppliedDivergent    bool   `json:"applied_divergent"`
	DivergentFieldCount uint32 `json:"divergent_field_count"`
}

func toReleaseSubscriberDTO(s domain.ReleaseAcknowledgement) releaseSubscriberDTO {
	return releaseSubscriberDTO{SessionID: s.SessionID, TargetRevision: s.TargetRevision, PinVersion: s.PinVersion, PinRevision: s.PinRevision, PinnedBy: s.PinnedBy, PinnedAt: unixMS(s.PinnedAt), LastAppliedVersion: s.LastAppliedVersion, DesiredVersion: s.DesiredVersion, DesiredRevision: s.DesiredRevision,
		Namespace:   namespaceRefDTO{Env: s.Namespace.Env, App: s.Namespace.App},
		ReleaseName: s.ReleaseName, SchemaVersion: s.SchemaVersion, ClientName: s.ClientName, InstanceID: s.InstanceID,
		Identity: s.Identity, State: s.State, ReleaseVersion: s.ReleaseVersion,
		ActivationRevision: s.ActivationRevision, RejectionCategory: s.RejectionCategory,
		Diagnostic: s.Diagnostic, ClientTimestampUnixMS: unixMS(s.ClientTimestamp),
		ServerTimestampUnixMS: unixMS(s.ServerTimestamp), Connected: s.Connected,
		AppliedDivergent: s.AppliedDivergent, DivergentFieldCount: s.DivergentFieldCount,
	}
}

// --- keys ------------------------------------------------------------------

type keyDTO struct {
	ID              string `json:"id"`
	Source          string `json:"source"`
	State           string `json:"state"`
	CreatedAtUnixMS int64  `json:"created_at_unix_ms"`
}

func toKeyDTO(k domain.KeyMetadata) keyDTO {
	return keyDTO{
		ID:              k.ID,
		Source:          k.Source,
		State:           k.State,
		CreatedAtUnixMS: unixMS(k.CreatedAt),
	}
}
