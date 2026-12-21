package httpserver

import (
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/crypto"
	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/metrics"
	"github.com/Suhaibinator/kms/internal/storage"
)

// newAPIMux registers every JSON API route. Method-aware patterns give
// automatic 405 responses for the wrong verb.
func (s *server) newAPIMux() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("GET /api/v1/whoami", s.handleWhoAmI)
	mux.HandleFunc("GET /api/v1/applications", s.handleListApplications)
	mux.HandleFunc("POST /api/v1/applications", s.handleCreateApplication)
	mux.HandleFunc("PATCH /api/v1/applications", s.handleUpdateApplication)
	mux.HandleFunc("DELETE /api/v1/applications", s.handleDeleteApplication)
	mux.HandleFunc("POST /api/v1/applications/archive", s.handleArchiveApplication)
	mux.HandleFunc("POST /api/v1/applications/unarchive", s.handleUnarchiveApplication)
	mux.HandleFunc("GET /api/v1/applications/get", s.handleGetApplication)
	mux.HandleFunc("GET /api/v1/applications/dashboard", s.handleApplicationDashboard)
	mux.HandleFunc("GET /api/v1/applications/overview", s.handleApplicationOverview)
	mux.HandleFunc("POST /api/v1/applications/ship", s.handleShipApplication)
	mux.HandleFunc("POST /api/v1/applications/defaults", s.handleApplicationDefaults)
	mux.HandleFunc("POST /api/v1/applications/{application}/schema-migration", s.handleApplicationSchemaMigration)
	mux.HandleFunc("POST /api/v1/applications/environments/clone", s.handleCloneEnvironment)
	mux.HandleFunc("PUT /api/v1/applications/parameters", s.handlePutApplicationParameter)

	mux.HandleFunc("GET /api/v1/namespaces", s.handleListNamespaces)
	mux.HandleFunc("POST /api/v1/namespaces", s.handleCreateNamespace)
	mux.HandleFunc("PATCH /api/v1/namespaces", s.handleUpdateNamespace)
	mux.HandleFunc("DELETE /api/v1/namespaces", s.handleDeleteNamespace)

	mux.HandleFunc("GET /api/v1/parameters", s.handleListParameters)
	mux.HandleFunc("GET /api/v1/parameters/get", s.handleGetParameter)
	mux.HandleFunc("GET /api/v1/parameters/metadata", s.handleParameterMetadata)
	mux.HandleFunc("PUT /api/v1/parameters", s.handlePutParameter)
	mux.HandleFunc("DELETE /api/v1/parameters", s.handleDeleteParameter)

	mux.HandleFunc("GET /api/v1/secrets", s.handleListSecrets)
	mux.HandleFunc("GET /api/v1/secrets/metadata", s.handleSecretMetadata)
	mux.HandleFunc("POST /api/v1/secrets", s.handlePutSecret)
	mux.HandleFunc("POST /api/v1/secrets/reveal", s.handleRevealSecret)
	mux.HandleFunc("POST /api/v1/secrets/disable", s.handleDisableSecret)
	mux.HandleFunc("POST /api/v1/secrets/destroy", s.handleDestroySecret)
	mux.HandleFunc("POST /api/v1/secrets/promote", s.handlePromoteSecret)
	mux.HandleFunc("POST /api/v1/secrets/bind", s.handleBindSecret)
	mux.HandleFunc("POST /api/v1/secrets/unbind", s.handleUnbindSecret)
	mux.HandleFunc("POST /api/v1/secrets/binding-cohort/preview", s.handlePreviewSecretBindingCohort)
	mux.HandleFunc("POST /api/v1/secrets/binding-key/rotate", s.handleRotateSecretBindingKey)
	mux.HandleFunc("POST /api/v1/secrets/binding-cohort/purge", s.handlePurgeSecretBindingCohort)
	mux.HandleFunc("POST /api/v1/secrets/unbound-versions/preview", s.handlePreviewSecretUnboundVersions)
	mux.HandleFunc("POST /api/v1/secrets/unbound-versions/purge", s.handlePurgeSecretUnboundVersions)
	mux.HandleFunc("DELETE /api/v1/secrets", s.handleDeleteSecret)

	mux.HandleFunc("GET /api/v1/policies", s.handleListPolicies)
	mux.HandleFunc("POST /api/v1/policies", s.handleCreatePolicy)
	mux.HandleFunc("PUT /api/v1/policies", s.handleUpdatePolicy)
	mux.HandleFunc("DELETE /api/v1/policies", s.handleDeletePolicy)

	mux.HandleFunc("GET /api/v1/identities", s.handleListIdentities)
	mux.HandleFunc("POST /api/v1/identities", s.handleCreateIdentity)
	mux.HandleFunc("POST /api/v1/identities/rotate", s.handleRotateIdentity)
	mux.HandleFunc("POST /api/v1/identities/issue-cert", s.handleIssueCert)
	mux.HandleFunc("POST /api/v1/identities/revoke-cert", s.handleRevokeCert)
	mux.HandleFunc("POST /api/v1/identities/revoke", s.handleRevokeIdentity)
	mux.HandleFunc("POST /api/v1/identities/{name}/external-mtls", s.handleSetIdentityExternalMTLS)
	mux.HandleFunc("GET /api/v1/external-mtls", s.handleExternalMTLSStatus)

	mux.HandleFunc("GET /api/v1/audit", s.handleListAudit)
	mux.HandleFunc("GET /api/v1/posture", s.handlePosture)
	mux.HandleFunc("GET /api/v1/subscribers", s.handleListSubscribers)
	mux.HandleFunc("POST /api/v1/release-subscribers/pin", s.handleSetReleasePin)
	mux.HandleFunc("GET /api/v1/release-subscribers", s.handleListReleaseSubscribers)
	mux.HandleFunc("GET /api/v1/release-subscribers/history", s.handleReleaseSubscriberHistory)
	mux.HandleFunc("GET /api/v1/release-subscribers/stream", s.handleReleaseSubscriberStream)

	mux.HandleFunc("GET /api/v1/releases", s.handleListReleases)
	mux.HandleFunc("GET /api/v1/releases/schema-versions", s.handleListReleaseSchemaVersions)
	mux.HandleFunc("POST /api/v1/releases", s.handleCreateRelease)
	mux.HandleFunc("GET /api/v1/releases/get", s.handleGetRelease)
	mux.HandleFunc("GET /api/v1/releases/active", s.handleGetActiveRelease)
	mux.HandleFunc("POST /api/v1/releases/validate", s.handleValidateRelease)
	mux.HandleFunc("POST /api/v1/releases/activate", s.handleActivateRelease)
	mux.HandleFunc("POST /api/v1/releases/rollback", s.handleRollbackRelease)
	mux.HandleFunc("GET /api/v1/releases/diff", s.handleDiffReleases)
	mux.HandleFunc("GET /api/v1/configuration-schemas", s.handleListConfigurationSchemas)
	mux.HandleFunc("POST /api/v1/configuration-schemas", s.handleCreateConfigurationSchema)
	mux.HandleFunc("GET /api/v1/keys", s.handleListKeys)

	return mux
}

// --- applications ----------------------------------------------------------

func (s *server) handleListApplications(w http.ResponseWriter, r *http.Request) {
	archiveFilter := storage.ApplicationsActiveOnly
	switch r.URL.Query().Get("archived") {
	case "", "exclude":
	case "include":
		archiveFilter = storage.ApplicationsIncludeAll
	case "only":
		archiveFilter = storage.ApplicationsArchivedOnly
	default:
		s.writeError(w, r, domain.Errorf(domain.ErrInvalidArgument, "archived must be exclude, include, or only"))
		return
	}
	items, next, err := s.svc.ListApplicationsFiltered(r.Context(), principalFrom(r.Context()), listPage(r), archiveFilter)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]applicationDTO, 0, len(items))
	for _, app := range items {
		out = append(out, toApplicationDTO(app))
	}
	writeJSON(w, http.StatusOK, map[string]any{"applications": out, "next_page_token": next})
}

type applicationRequest struct {
	Name          string                            `json:"name"`
	Description   string                            `json:"description"`
	ReleaseName   string                            `json:"release_name"`
	SchemaVersion uint64                            `json:"schema_version"`
	Contract      []domain.ApplicationContractField `json:"contract"`
	Schema        *struct {
		SchemaJSON   string `json:"schema_json"`
		MetadataJSON string `json:"metadata_json"`
	} `json:"schema"`
}

func decodeApplication(w http.ResponseWriter, r *http.Request) (applicationRequest, error) {
	var body applicationRequest
	if err := decodeJSON(w, r, &body); err != nil {
		return applicationRequest{}, err
	}
	return body, nil
}

func (body applicationRequest) application() domain.Application {
	return domain.Application{Name: body.Name, Description: body.Description, ReleaseName: body.ReleaseName, SchemaVersion: body.SchemaVersion, Contract: body.Contract}
}

func (s *server) handleCreateApplication(w http.ResponseWriter, r *http.Request) {
	body, err := decodeApplication(w, r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	app := body.application()
	if body.Schema != nil {
		out, schema, err := s.svc.CreateApplicationWithSchema(r.Context(), principalFrom(r.Context()), app, body.Schema.SchemaJSON, body.Schema.MetadataJSON)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"application": toApplicationDTO(out), "schema": toSchemaDTO(schema)})
		return
	}
	out, err := s.svc.CreateApplication(r.Context(), principalFrom(r.Context()), app)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"application": toApplicationDTO(out)})
}

func (s *server) handleUpdateApplication(w http.ResponseWriter, r *http.Request) {
	body, err := decodeApplication(w, r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out, err := s.svc.UpdateApplication(r.Context(), principalFrom(r.Context()), body.application())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"application": toApplicationDTO(out)})
}

func (s *server) handleDeleteApplication(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.DeleteApplication(r.Context(), principalFrom(r.Context()), r.URL.Query().Get("name")); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *server) handleArchiveApplication(w http.ResponseWriter, r *http.Request) {
	s.handleApplicationLifecycle(w, r, true)
}

func (s *server) handleUnarchiveApplication(w http.ResponseWriter, r *http.Request) {
	s.handleApplicationLifecycle(w, r, false)
}

func (s *server) handleApplicationLifecycle(w http.ResponseWriter, r *http.Request, archive bool) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	var app domain.Application
	var err error
	if archive {
		app, err = s.svc.ArchiveApplication(r.Context(), principalFrom(r.Context()), body.Name)
	} else {
		app, err = s.svc.UnarchiveApplication(r.Context(), principalFrom(r.Context()), body.Name)
	}
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"application": toApplicationDTO(app)})
}

func (s *server) handleApplicationDashboard(w http.ResponseWriter, r *http.Request) {
	dashboard, err := s.svc.GetApplicationDashboard(r.Context(), principalFrom(r.Context()), r.URL.Query().Get("name"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toApplicationDashboardDTO(dashboard))
}

func (s *server) handlePutApplicationParameter(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Application      string   `json:"application"`
		Key              string   `json:"key"`
		Value            string   `json:"value"`
		ContentType      string   `json:"content_type"`
		MetadataJSON     string   `json:"metadata_json"`
		Environments     []string `json:"environments"`
		PreserveMetadata bool     `json:"preserve_metadata"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	results, err := s.svc.PutApplicationParameter(r.Context(), principalFrom(r.Context()), body.Application, body.Key, body.Value, body.ContentType, body.MetadataJSON, body.Environments, body.PreserveMetadata)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

// --- auth & health ---------------------------------------------------------

// handleLogin exchanges a bearer token — plus, for an admin under the client
// certificate requirement, the certificate on this connection — for the
// caller's identity. It is the console's "are these credentials good?" probe:
// the browser keeps sending the token per request afterwards, and TLS keeps
// supplying the certificate. Every failure is the same generic 401 so the
// endpoint is not an oracle for which half was wrong.
func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	meta := metaFrom(r.Context())
	// serveAPI has already enforced the method and content type without
	// charging anything. The body (bounded by decodeJSON) decides the
	// admission class: a malformed body or one with no token is not an
	// attempt — there is nothing to verify — and is charged to the
	// credentialless class, so such requests are bounded but can never spend
	// the verification budget shared with every other endpoint. Only a request
	// that presents a token reaches that budget, and a drained credentialless
	// class never stands in its way.
	var body struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		if s.admitCredentialless(w, meta.ip) {
			s.writeError(w, r, err)
		}
		return
	}
	if strings.TrimSpace(body.Token) == "" {
		// A certificate alone never signs anyone in; without a token there is
		// nothing to verify.
		if s.admitCredentialless(w, meta.ip) {
			s.writeError(w, r, domain.Errorf(domain.ErrUnauthenticated, "missing credentials"))
		}
		return
	}
	if !s.loginLimiter.Allow(meta.ip) {
		s.rateLimited(metrics.LimiterHTTPLogin)
		writeErrorCode(w, http.StatusTooManyRequests, "rate_limited", "too many requests; slow down")
		return
	}
	pr, err := s.svc.ResolvePrincipal(r.Context(), credentialsForRequest(r, meta.ip, body.Token))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"identity":    map[string]string{"name": pr.Identity.Name, "kind": pr.Identity.Kind},
		"auth_method": string(pr.Method),
	})
}

// handleHealth is the API health endpoint (no auth). It reports the admin
// client-certificate posture for compatibility with existing consumers:
// admin_client_cert_required is the server's effective setting, and
// client_cert_presented says whether *this* connection carried a chain-verified
// certificate. Neither reveals anything about a token's validity.
func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ready := s.svc.Ready(r.Context()) == nil
	var rev uint64
	if ready {
		rev, _ = s.svc.CurrentRevision(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"healthy":                    true,
		"ready":                      ready,
		"version":                    s.version(),
		"current_revision":           rev,
		"grpc_addr":                  s.cfg.GRPCAddr,
		"tls_enabled":                s.cfg.TLSEnabled || r.TLS != nil,
		"admin_client_cert_required": s.cfg.AdminClientCertRequired,
		"client_cert_presented":      peerCertFromRequest(r) != nil,
	})
}

// handleWhoAmI returns the caller's identity description. Any authenticated
// identity may call it; no policy check applies. It is the SDK's
// namespace-discovery mechanism.
func (s *server) handleWhoAmI(w http.ResponseWriter, r *http.Request) {
	res, err := s.svc.WhoAmI(r.Context(), principalFrom(r.Context()))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":        res.Name,
		"kind":        res.Kind,
		"namespace":   toNamespaceRefDTO(res.Namespace),
		"auth_method": string(res.Method),
	})
}

// handleCA serves the built-in CA public certificate. No auth (see serveAPI).
func (s *server) handleCA(w http.ResponseWriter, r *http.Request) {
	pem, err := s.svc.CACertPEM()
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cert_pem": string(pem)})
}

func (s *server) handleLiveness(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *server) handleReadiness(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.svc.Ready(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready"))
}

// --- namespaces ------------------------------------------------------------

func (s *server) handleListNamespaces(w http.ResponseWriter, r *http.Request) {
	items, next, err := s.svc.ListNamespaces(r.Context(), principalFrom(r.Context()), listPage(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]namespaceDTO, 0, len(items))
	for _, n := range items {
		out = append(out, toNamespaceDTO(n))
	}
	writeJSON(w, http.StatusOK, map[string]any{"namespaces": out, "next_page_token": next})
}

func (s *server) handleCreateNamespace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Env                string   `json:"env"`
		App                string   `json:"app"`
		Description        string   `json:"description"`
		AllowedAuthMethods []string `json:"allowed_auth_methods"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	ns, err := s.svc.CreateNamespace(r.Context(), principalFrom(r.Context()),
		domain.NamespaceRef{Env: body.Env, App: body.App}, body.Description,
		authMethodsFromStrings(body.AllowedAuthMethods))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"namespace": toNamespaceDTO(ns)})
}

func (s *server) handleUpdateNamespace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Env                string   `json:"env"`
		App                string   `json:"app"`
		Description        string   `json:"description"`
		AllowedAuthMethods []string `json:"allowed_auth_methods"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	ns, err := s.svc.UpdateNamespace(r.Context(), principalFrom(r.Context()),
		domain.NamespaceRef{Env: body.Env, App: body.App}, body.Description,
		authMethodsFromStrings(body.AllowedAuthMethods))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"namespace": toNamespaceDTO(ns)})
}

func (s *server) handleDeleteNamespace(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.DeleteNamespace(r.Context(), principalFrom(r.Context()), nsRefFromQuery(r)); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// --- parameters ------------------------------------------------------------

func (s *server) handleListParameters(w http.ResponseWriter, r *http.Request) {
	items, next, err := s.svc.ListParameters(r.Context(), principalFrom(r.Context()),
		nsRefFromQuery(r), r.URL.Query().Get("key_prefix"), listPage(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]parameterDTO, 0, len(items))
	for _, p := range items {
		out = append(out, toParameterDTO(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"parameters": out, "next_page_token": next})
}

func (s *server) handleGetParameter(w http.ResponseWriter, r *http.Request) {
	version, err := parseVersion(r.URL.Query().Get("version"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	p, err := s.svc.GetParameter(r.Context(), principalFrom(r.Context()),
		refFromQuery(r), version, r.URL.Query().Get("label"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"parameter": toParameterDTO(p)})
}

func (s *server) handleParameterMetadata(w http.ResponseWriter, r *http.Request) {
	info, err := s.svc.GetParameterInfo(r.Context(), principalFrom(r.Context()), refFromQuery(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toParameterInfoDTO(info))
}

func (s *server) handlePutParameter(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		CreateOnly   bool   `json:"create_only"`
		Value        string `json:"value"`
		ContentType  string `json:"content_type"`
		MetadataJSON string `json:"metadata_json"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	put := s.svc.PutParameter
	if body.CreateOnly {
		put = s.svc.CreateParameter
	}
	version, revision, err := put(r.Context(), principalFrom(r.Context()),
		body.ref(), body.Value, body.ContentType, body.MetadataJSON)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": version, "revision": revision})
}

func (s *server) handleDeleteParameter(w http.ResponseWriter, r *http.Request) {
	revision, err := s.svc.DeleteParameter(r.Context(), principalFrom(r.Context()), refFromQuery(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": revision})
}

// --- secrets ---------------------------------------------------------------

func (s *server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	items, next, err := s.svc.ListSecrets(r.Context(), principalFrom(r.Context()),
		nsRefFromQuery(r), r.URL.Query().Get("key_prefix"), listPage(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]secretMetadataDTO, 0, len(items))
	for _, sec := range items {
		out = append(out, toSecretMetadataDTO(sec))
	}
	writeJSON(w, http.StatusOK, map[string]any{"secrets": out, "next_page_token": next})
}

func (s *server) handleSecretMetadata(w http.ResponseWriter, r *http.Request) {
	sec, err := s.svc.GetSecretInfo(r.Context(), principalFrom(r.Context()), refFromQuery(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"secret": toSecretMetadataDTO(sec)})
}

func (s *server) handlePutSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		ValueBase64     string `json:"value_base64"`
		ContentType     string `json:"content_type"`
		MetadataJSON    string `json:"metadata_json"`
		BindingKey      string `json:"binding_key"`
		CreateOnly      bool   `json:"create_only"`
		ExpiresAtUnixMS int64  `json:"expires_at_unix_ms"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	value, err := base64.StdEncoding.DecodeString(body.ValueBase64)
	if err != nil {
		s.writeError(w, r, invalidArg("value_base64 is not valid base64"))
		return
	}
	res, err := s.svc.PutSecret(r.Context(), principalFrom(r.Context()), core.PutSecretInput{
		Ref:         body.ref(),
		Value:       value,
		ContentType: body.ContentType,
		Metadata:    body.MetadataJSON,
		BindingKey:  body.BindingKey,
		CreateOnly:  body.CreateOnly,
		ExpiresAt:   body.ExpiresAtUnixMS,
	})
	crypto.Zero(value)
	body.BindingKey = ""
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	resp := map[string]any{"version": res.Version, "revision": res.Revision}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleRevealSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		Version    uint64 `json:"version"`
		Label      string `json:"label"`
		BindingKey string `json:"binding_key"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	pr := principalFrom(r.Context())
	// Credentials are operation-local request fields and are never retained.
	val, err := s.svc.RevealSecret(r.Context(), pr, body.ref(), body.Version, body.Label, body.BindingKey)
	body.BindingKey = ""
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	valueBase64 := base64.StdEncoding.EncodeToString(val.Value)
	crypto.Zero(val.Value)
	writeJSON(w, http.StatusOK, map[string]any{
		"env":          val.Ref.NS.Env,
		"app":          val.Ref.NS.App,
		"key":          val.Ref.Key,
		"version":      val.Version,
		"value_base64": valueBase64,
		"content_type": val.ContentType,
	})
}

func (s *server) handleDisableSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		Version uint64 `json:"version"`
		Enable  bool   `json:"enable"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	revision, err := s.svc.DisableSecret(r.Context(), principalFrom(r.Context()), body.ref(), body.Version, body.Enable)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": revision})
}

func (s *server) handleDestroySecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		Version uint64 `json:"version"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	revision, err := s.svc.DestroySecretVersion(r.Context(), principalFrom(r.Context()), body.ref(), body.Version)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": revision})
}

func (s *server) handlePromoteSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		Version uint64 `json:"version"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	current, previous, revision, err := s.svc.PromoteSecretVersion(r.Context(), principalFrom(r.Context()), body.ref(), body.Version)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"current_version":  current,
		"previous_version": previous,
		"revision":         revision,
	})
}

func (s *server) handleBindSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		ExpectedCurrentVersion uint64 `json:"expected_current_version"`
		BindingKey             string `json:"binding_key"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.svc.BindSecret(r.Context(), principalFrom(r.Context()), body.ref(), body.ExpectedCurrentVersion, body.BindingKey)
	body.BindingKey = ""
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeSecretVersionTransitionResult(w, result)
}

func (s *server) handleUnbindSecret(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		ExpectedCurrentVersion uint64 `json:"expected_current_version"`
		BindingKey             string `json:"binding_key"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.svc.UnbindSecret(r.Context(), principalFrom(r.Context()), body.ref(), body.ExpectedCurrentVersion, body.BindingKey)
	body.BindingKey = ""
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeSecretVersionTransitionResult(w, result)
}

func (s *server) handlePreviewSecretBindingCohort(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		AnchorVersion uint64 `json:"anchor_version"`
		BindingKey    string `json:"binding_key"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.svc.PreviewSecretBindingCohort(r.Context(), principalFrom(r.Context()), body.ref(), body.AnchorVersion, body.BindingKey)
	body.BindingKey = ""
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeSecretBindingCohortResult(w, result)
}

func (s *server) handleRotateSecretBindingKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		ExpectedCurrentVersion uint64 `json:"expected_current_version"`
		BindingKey             string `json:"binding_key"`
		NewBindingKey          string `json:"new_binding_key"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.svc.RotateSecretBindingKey(r.Context(), principalFrom(r.Context()), body.ref(), body.ExpectedCurrentVersion, body.BindingKey, body.NewBindingKey)
	body.BindingKey = ""
	body.NewBindingKey = ""
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeSecretVersionTransitionResult(w, result)
}

func (s *server) handlePurgeSecretBindingCohort(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		AnchorVersion            uint64   `json:"anchor_version"`
		BindingKey               string   `json:"binding_key"`
		ExpectedRevision         uint64   `json:"expected_revision"`
		ExpectedAffectedVersions []uint64 `json:"expected_affected_versions"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.svc.PurgeSecretBindingCohort(r.Context(), principalFrom(r.Context()), body.ref(), body.AnchorVersion, body.BindingKey, body.ExpectedRevision, body.ExpectedAffectedVersions)
	body.BindingKey = ""
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeSecretBindingCohortResult(w, result)
}

func (s *server) handlePreviewSecretUnboundVersions(w http.ResponseWriter, r *http.Request) {
	var body struct{ refFields }
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.svc.PreviewSecretUnboundVersions(r.Context(), principalFrom(r.Context()), body.ref())
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeSecretVersionSetResult(w, result)
}

func (s *server) handlePurgeSecretUnboundVersions(w http.ResponseWriter, r *http.Request) {
	var body struct {
		refFields
		ExpectedRevision         uint64   `json:"expected_revision"`
		ExpectedAffectedVersions []uint64 `json:"expected_affected_versions"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	result, err := s.svc.PurgeSecretUnboundVersions(r.Context(), principalFrom(r.Context()), body.ref(), body.ExpectedRevision, body.ExpectedAffectedVersions)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeSecretVersionSetResult(w, result)
}

func writeSecretVersionTransitionResult(w http.ResponseWriter, result core.SecretVersionTransitionResult) {
	writeJSON(w, http.StatusOK, map[string]any{
		"current_version":  result.CurrentVersion,
		"previous_version": result.PreviousVersion,
		"revision":         result.Revision,
	})
}

func writeSecretVersionSetResult(w http.ResponseWriter, result core.SecretVersionSetResult) {
	writeJSON(w, http.StatusOK, map[string]any{
		"affected_versions": append([]uint64(nil), result.AffectedVersions...),
		"revision":          result.Revision,
	})
}

func writeSecretBindingCohortResult(w http.ResponseWriter, result core.SecretBindingCohortResult) {
	writeJSON(w, http.StatusOK, map[string]any{
		"anchor_version":    result.AnchorVersion,
		"affected_versions": append([]uint64(nil), result.AffectedVersions...),
		"revision":          result.Revision,
	})
}

func (s *server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	revision, err := s.svc.DeleteSecret(r.Context(), principalFrom(r.Context()), refFromQuery(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"revision": revision})
}

// --- policies --------------------------------------------------------------

func (s *server) handleListPolicies(w http.ResponseWriter, r *http.Request) {
	items, next, err := s.svc.ListPolicies(r.Context(), principalFrom(r.Context()), listPage(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]policyDTO, 0, len(items))
	for _, p := range items {
		out = append(out, toPolicyDTO(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": out, "next_page_token": next})
}

func (s *server) handleCreatePolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.decodePolicy(w, r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out, err := s.svc.CreatePolicy(r.Context(), principalFrom(r.Context()), p)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": toPolicyDTO(out)})
}

func (s *server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.decodePolicy(w, r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out, err := s.svc.UpdatePolicy(r.Context(), principalFrom(r.Context()), p)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": toPolicyDTO(out)})
}

func (s *server) handleDeletePolicy(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.DeletePolicy(r.Context(), principalFrom(r.Context()), r.URL.Query().Get("name")); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *server) decodePolicy(w http.ResponseWriter, r *http.Request) (domain.Policy, error) {
	var body struct {
		Policy policyDTO `json:"policy"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		return domain.Policy{}, err
	}
	return body.Policy.toDomain(), nil
}

// --- identities ------------------------------------------------------------

func (s *server) handleListIdentities(w http.ResponseWriter, r *http.Request) {
	items, next, err := s.svc.ListIdentities(r.Context(), principalFrom(r.Context()), listPage(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]identityDTO, 0, len(items))
	for _, id := range items {
		out = append(out, toIdentityDTO(id))
	}
	writeJSON(w, http.StatusOK, map[string]any{"identities": out, "next_page_token": next})
}

func (s *server) handleCreateIdentity(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name           string           `json:"name"`
		Kind           string           `json:"kind"`
		Namespace      *namespaceRefDTO `json:"namespace"`
		AuthMethods    []string         `json:"auth_methods"`
		CertTTLSeconds int64            `json:"cert_ttl_seconds"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	res, err := s.svc.CreateIdentity(r.Context(), principalFrom(r.Context()), core.CreateIdentityInput{
		Name:        body.Name,
		Kind:        body.Kind,
		Namespace:   body.Namespace.toDomain(),
		AuthMethods: authMethodsFromStrings(body.AuthMethods),
		CertTTL:     time.Duration(body.CertTTLSeconds) * time.Second,
	})
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	resp := map[string]any{"identity": toIdentityDTO(res.Identity)}
	if res.Token != "" {
		resp["token"] = res.Token
	}
	if res.Cert != nil {
		resp["cert"] = toCertBundleDTO(res.Cert)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *server) handleSetIdentityExternalMTLS(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	if body.Enabled == nil {
		s.writeError(w, r, domain.Errorf(domain.ErrInvalidArgument, "enabled is required"))
		return
	}
	if err := s.svc.SetIdentityExternalMTLS(r.Context(), principalFrom(r.Context()), r.PathValue("name"), *body.Enabled); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *server) handleExternalMTLSStatus(w http.ResponseWriter, r *http.Request) {
	status, err := s.svc.ExternalMTLSStatus(r.Context(), principalFrom(r.Context()))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *server) handleRotateIdentity(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	token, err := s.svc.RotateIdentityToken(r.Context(), principalFrom(r.Context()), body.Name)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": token})
}

func (s *server) handleIssueCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string `json:"name"`
		TTLSeconds int64  `json:"ttl_seconds"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	bundle, err := s.svc.IssueIdentityCertificate(r.Context(), principalFrom(r.Context()),
		body.Name, time.Duration(body.TTLSeconds)*time.Second)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cert": toCertBundleDTO(bundle)})
}

func (s *server) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name   string `json:"name"`
		Serial string `json:"serial"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.svc.RevokeIdentityCertificate(r.Context(), principalFrom(r.Context()), body.Name, body.Serial); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *server) handleRevokeIdentity(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		s.writeError(w, r, err)
		return
	}
	if err := s.svc.RevokeIdentity(r.Context(), principalFrom(r.Context()), body.Name); err != nil {
		s.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// toCertBundleDTO renders a one-time cert issuance for the wire.
func toCertBundleDTO(b *core.CertBundle) certBundleDTO {
	return certBundleDTO{
		CertPEM:        b.CertPEM,
		KeyPEM:         b.KeyPEM,
		Serial:         b.Serial,
		NotAfterUnixMS: unixMS(b.NotAfter),
	}
}

// --- audit / subscribers / keys --------------------------------------------

func (s *server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, err := parseUnixMS(q.Get("from_unix_ms"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	to, err := parseUnixMS(q.Get("to_unix_ms"))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	decision := q.Get("decision")
	if !domain.ValidAuditDecision(decision) {
		s.writeError(w, r, invalidArg("decision must be allow, deny, or error"))
		return
	}
	filter := domain.AuditFilter{
		Env:           q.Get("env"),
		App:           q.Get("app"),
		KeyPrefix:     q.Get("key_prefix"),
		ActorIdentity: q.Get("actor"),
		EventType:     q.Get("event_type"),
		Decision:      decision,
		From:          from,
		To:            to,
	}
	items, next, err := s.svc.ListAuditEvents(r.Context(), principalFrom(r.Context()), filter, listPage(r))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]auditEventDTO, 0, len(items))
	for _, e := range items {
		out = append(out, toAuditEventDTO(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out, "next_page_token": next})
}

func (s *server) handleListSubscribers(w http.ResponseWriter, r *http.Request) {
	subs, rev, err := s.svc.ListSubscribers(r.Context(), principalFrom(r.Context()))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]subscriberDTO, 0, len(subs))
	for _, sub := range subs {
		out = append(out, toSubscriberDTO(sub))
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscribers": out, "current_revision": rev})
}

func (s *server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.svc.ListKeyMetadata(r.Context(), principalFrom(r.Context()))
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	out := make([]keyDTO, 0, len(keys))
	for _, k := range keys {
		out = append(out, toKeyDTO(k))
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": out})
}

// --- shared helpers --------------------------------------------------------

func (s *server) version() string {
	if s.cfg.Version != "" {
		return s.cfg.Version
	}
	return s.svc.Version()
}
