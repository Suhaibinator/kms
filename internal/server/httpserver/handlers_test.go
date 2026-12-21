package httpserver

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/storage"
)

// createNS registers a namespace via the admin API with the given auth methods.
func (e *testEnv) createNS(env, app string, methods ...string) {
	e.t.Helper()
	body := map[string]any{"env": env, "app": app, "description": env + "/" + app}
	if methods != nil {
		body["allowed_auth_methods"] = methods
	}
	w := e.admin(http.MethodPost, "/api/v1/namespaces", body)
	mustStatus(e.t, w, http.StatusOK)
}

func TestLogin(t *testing.T) {
	e := newTestEnv(t)

	w := e.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"token": e.adminToken}, nil)
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	id, _ := body["identity"].(map[string]any)
	if id["name"] != "admin" || id["kind"] != "admin" {
		t.Fatalf("identity = %v", id)
	}
	if body["auth_method"] != "token" {
		t.Fatalf("auth_method = %v, want token", body["auth_method"])
	}

	w = e.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"token": "wrong"}, nil)
	mustStatus(t, w, http.StatusUnauthorized)
	if errCode(t, w) != "unauthenticated" {
		t.Fatalf("code = %s", errCode(t, w))
	}

	// A certificate alone is never a sign-in: an empty token is refused with
	// the same generic 401, without consulting any credential.
	w = e.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"token": "   "}, nil)
	mustStatus(t, w, http.StatusUnauthorized)
	if errCode(t, w) != "unauthenticated" {
		t.Fatalf("empty token code = %s", errCode(t, w))
	}
}

func TestHealthNoAuth(t *testing.T) {
	e := newTestEnv(t)
	w := e.do(http.MethodGet, "/api/v1/health", nil, nil)
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	if body["healthy"] != true || body["ready"] != true {
		t.Fatalf("health body = %v", body)
	}
	if body["version"] != "test-version" {
		t.Fatalf("version = %v", body["version"])
	}
}

func TestWhoAmI(t *testing.T) {
	e := newTestEnv(t)
	w := e.admin(http.MethodGet, "/api/v1/whoami", nil)
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	if body["name"] != "admin" || body["kind"] != "admin" {
		t.Fatalf("whoami = %v", body)
	}
	if body["auth_method"] != "token" {
		t.Fatalf("auth_method = %v", body["auth_method"])
	}
	if body["namespace"] != nil {
		t.Fatalf("expected null namespace for unbound admin, got %v", body["namespace"])
	}

	// whoami requires authentication.
	w = e.do(http.MethodGet, "/api/v1/whoami", nil, nil)
	mustStatus(t, w, http.StatusUnauthorized)
}

func TestCANoAuth(t *testing.T) {
	e := newTestEnv(t)
	// No Authorization header: the CA cert is public.
	w := e.do(http.MethodGet, "/api/v1/ca", nil, nil)
	mustStatus(t, w, http.StatusOK)
	pem, _ := decodeBody(t, w)["cert_pem"].(string)
	if !strings.Contains(pem, "BEGIN CERTIFICATE") {
		t.Fatalf("cert_pem = %q", pem)
	}
}

func TestAuthMiddleware(t *testing.T) {
	e := newTestEnv(t)

	w := e.do(http.MethodGet, "/api/v1/namespaces", nil, nil)
	mustStatus(t, w, http.StatusUnauthorized)

	w = e.do(http.MethodGet, "/api/v1/namespaces", nil, map[string]string{"Authorization": "Bearer nope"})
	mustStatus(t, w, http.StatusUnauthorized)

	w = e.admin(http.MethodGet, "/api/v1/namespaces", nil)
	mustStatus(t, w, http.StatusOK)
}

func TestReadinessGating(t *testing.T) {
	e := newTestEnvWith(t, false) // keyring not attached

	w := e.admin(http.MethodGet, "/api/v1/namespaces", nil)
	mustStatus(t, w, http.StatusServiceUnavailable)
	if errCode(t, w) != "unavailable" {
		t.Fatalf("code = %s", errCode(t, w))
	}

	w = e.do(http.MethodGet, "/api/v1/health", nil, nil)
	mustStatus(t, w, http.StatusOK)
	if decodeBody(t, w)["ready"] != false {
		t.Fatalf("expected ready=false")
	}
	w = e.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"token": e.adminToken}, nil)
	mustStatus(t, w, http.StatusOK)
}

func TestNamespacesCRUD(t *testing.T) {
	e := newTestEnv(t)

	// Create (default auth methods -> mtls).
	w := e.admin(http.MethodPost, "/api/v1/namespaces", map[string]any{
		"env": "prod", "app": "gradethis", "description": "backend",
	})
	mustStatus(t, w, http.StatusOK)
	ns, _ := decodeBody(t, w)["namespace"].(map[string]any)
	methods, _ := ns["allowed_auth_methods"].([]any)
	if len(methods) != 1 || methods[0] != "mtls" {
		t.Fatalf("default allowed_auth_methods = %v", ns["allowed_auth_methods"])
	}

	// List reports counts.
	w = e.admin(http.MethodGet, "/api/v1/namespaces", nil)
	mustStatus(t, w, http.StatusOK)
	list, _ := decodeBody(t, w)["namespaces"].([]any)
	if len(list) != 1 {
		t.Fatalf("namespaces = %v", list)
	}
	item := list[0].(map[string]any)
	if item["parameter_count"].(float64) != 0 || item["secret_count"].(float64) != 0 {
		t.Fatalf("counts = %v", item)
	}

	// Update (PATCH) description + auth methods (full replace).
	w = e.admin(http.MethodPatch, "/api/v1/namespaces", map[string]any{
		"env": "prod", "app": "gradethis", "description": "updated",
		"allowed_auth_methods": []string{"mtls", "token"},
	})
	mustStatus(t, w, http.StatusOK)
	ns = decodeBody(t, w)["namespace"].(map[string]any)
	if ns["description"] != "updated" || len(ns["allowed_auth_methods"].([]any)) != 2 {
		t.Fatalf("updated ns = %v", ns)
	}

	// Delete empty namespace succeeds.
	w = e.admin(http.MethodDelete, "/api/v1/namespaces?env=prod&app=gradethis", nil)
	mustStatus(t, w, http.StatusOK)
	w = e.admin(http.MethodGet, "/api/v1/namespaces", nil)
	if len(decodeBody(t, w)["namespaces"].([]any)) != 0 {
		t.Fatalf("namespace not deleted")
	}
}

func TestNamespaceDeleteNonEmpty(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	w := e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "rate-limit", "value": "100", "content_type": "integer",
	})
	mustStatus(t, w, http.StatusOK)

	// Non-empty namespace delete -> 412 failed_precondition.
	w = e.admin(http.MethodDelete, "/api/v1/namespaces?env=prod&app=gradethis", nil)
	mustStatus(t, w, http.StatusPreconditionFailed)
	if errCode(t, w) != "failed_precondition" {
		t.Fatalf("code = %s", errCode(t, w))
	}
}

func TestParametersLifecycle(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")

	w := e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "rate-limit", "value": "100", "content_type": "integer",
	})
	mustStatus(t, w, http.StatusOK)
	if decodeBody(t, w)["version"].(float64) != 1 {
		t.Fatalf("version != 1")
	}

	// Second put bumps version.
	w = e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "rate-limit", "value": "200", "content_type": "integer",
	})
	mustStatus(t, w, http.StatusOK)
	if decodeBody(t, w)["version"].(float64) != 2 {
		t.Fatalf("version != 2")
	}

	// Get current.
	w = e.admin(http.MethodGet, "/api/v1/parameters/get?env=prod&app=gradethis&key=rate-limit", nil)
	mustStatus(t, w, http.StatusOK)
	p, _ := decodeBody(t, w)["parameter"].(map[string]any)
	if p["value"] != "200" || p["version"].(float64) != 2 || p["env"] != "prod" || p["app"] != "gradethis" || p["key"] != "rate-limit" {
		t.Fatalf("param = %v", p)
	}

	// Get specific version.
	w = e.admin(http.MethodGet, "/api/v1/parameters/get?env=prod&app=gradethis&key=rate-limit&version=1", nil)
	if decodeBody(t, w)["parameter"].(map[string]any)["value"] != "100" {
		t.Fatalf("v1 value mismatch")
	}

	// Metadata.
	w = e.admin(http.MethodGet, "/api/v1/parameters/metadata?env=prod&app=gradethis&key=rate-limit", nil)
	mustStatus(t, w, http.StatusOK)
	md := decodeBody(t, w)
	if md["key"] != "rate-limit" || len(md["versions"].([]any)) != 2 {
		t.Fatalf("metadata = %v", md)
	}

	// List (namespace-scoped).
	w = e.admin(http.MethodGet, "/api/v1/parameters?env=prod&app=gradethis", nil)
	mustStatus(t, w, http.StatusOK)
	if len(decodeBody(t, w)["parameters"].([]any)) != 1 {
		t.Fatalf("list len")
	}

	// Delete.
	w = e.admin(http.MethodDelete, "/api/v1/parameters?env=prod&app=gradethis&key=rate-limit", nil)
	mustStatus(t, w, http.StatusOK)

	// Get after delete -> 404.
	w = e.admin(http.MethodGet, "/api/v1/parameters/get?env=prod&app=gradethis&key=rate-limit", nil)
	mustStatus(t, w, http.StatusNotFound)
	if errCode(t, w) != "not_found" {
		t.Fatalf("code = %s", errCode(t, w))
	}
}

func TestParameterInvalidArg(t *testing.T) {
	e := newTestEnv(t)
	// Missing env/app is an invalid argument (bad namespace).
	w := e.admin(http.MethodGet, "/api/v1/parameters/get?key=rate-limit", nil)
	mustStatus(t, w, http.StatusBadRequest)
	if errCode(t, w) != "invalid_argument" {
		t.Fatalf("code = %s", errCode(t, w))
	}
}

func TestParameterMissingNamespace(t *testing.T) {
	e := newTestEnv(t)
	// Writing into a namespace that does not exist -> 404.
	w := e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "ghost", "key": "k", "value": "1", "content_type": "integer",
	})
	mustStatus(t, w, http.StatusNotFound)
}

func TestConfigurationReleaseHTTPLifecycle(t *testing.T) {
	e := newReleaseTestEnv(t)
	w := e.admin(http.MethodPost, "/api/v1/applications", map[string]any{
		"name": "app", "release_name": "runtime",
		"schema": map[string]any{"schema_json": `{"type":"object"}`},
	})
	mustStatus(t, w, http.StatusCreated)
	pinnedSchema := decodeBody(t, w)["schema"].(map[string]any)
	e.createNS("prod", "app")

	w = e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "app", "key": "config/runtime", "value": `{"enabled":true}`, "content_type": "json",
	})
	mustStatus(t, w, http.StatusOK)

	w = e.admin(http.MethodPost, "/api/v1/configuration-schemas", map[string]any{
		"application": "app", "schema_json": `{"type":"object","properties":{"settings":{"type":"object"}},"required":["settings"]}`,
	})
	mustStatus(t, w, http.StatusCreated)
	schema := decodeBody(t, w)["schema"].(map[string]any)
	if schema["application"] != "app" || schema["release_name"] != "runtime" || schema["digest"] == "" {
		t.Fatalf("schema coordinates = %v", schema)
	}
	w = e.admin(http.MethodGet, "/api/v1/configuration-schemas?application=app&release_name=runtime", nil)
	mustStatus(t, w, http.StatusOK)
	if schemas := decodeBody(t, w)["schemas"].([]any); len(schemas) != 2 || schemas[0].(map[string]any)["application"] != "app" {
		t.Fatalf("schema list = %v", schemas)
	}
	w = e.admin(http.MethodPost, "/api/v1/configuration-schemas", map[string]any{
		"application": "app", "schema_json": `{"type":"object","properties":{"settings":{"type":"object"}},"required":["settings"]}`,
	})
	mustStatus(t, w, http.StatusConflict)

	w = e.admin(http.MethodPost, "/api/v1/releases", map[string]any{
		"namespace": map[string]any{"env": "prod", "app": "app"},
		"name":      "runtime", "schema_version": pinnedSchema["version"],
		"entries": []map[string]any{{
			"alias": "settings", "kind": "parameter",
			"ref":   map[string]any{"namespace": map[string]any{"env": "prod", "app": "app"}, "key": "config/runtime"},
			"label": "current",
		}},
	})
	mustStatus(t, w, http.StatusCreated)
	release := decodeBody(t, w)["release"].(map[string]any)
	if release["digest"] == "" || release["version"].(float64) != 1 {
		t.Fatalf("release = %v", release)
	}
	entries := release["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["parameter_digest"] == "" {
		t.Fatalf("release entries = %v", entries)
	}

	w = e.admin(http.MethodPost, "/api/v1/releases/validate", map[string]any{
		"namespace": map[string]any{"env": "prod", "app": "app"}, "name": "runtime", "version": 1, "schema_version": 1,
	})
	mustStatus(t, w, http.StatusOK)
	if decodeBody(t, w)["valid"] != true {
		t.Fatal("release should validate")
	}

	w = e.admin(http.MethodPost, "/api/v1/releases/activate", map[string]any{
		"namespace": map[string]any{"env": "prod", "app": "app"}, "name": "runtime", "version": 1, "schema_version": 1,
		"expected_current_version": 0,
	})
	mustStatus(t, w, http.StatusOK)
	activation := decodeBody(t, w)
	if activation["changed"] != true || activation["activation_revision"].(float64) == 0 {
		t.Fatalf("activation = %v", activation)
	}

	w = e.admin(http.MethodGet, "/api/v1/releases/active?env=prod&app=app&name=runtime&schema_version=1", nil)
	mustStatus(t, w, http.StatusOK)
	if decodeBody(t, w)["release"].(map[string]any)["version"].(float64) != 1 {
		t.Fatal("active release version mismatch")
	}

	// Presence-aware CAS distinguishes an omitted guard from expect-no-active.
	w = e.admin(http.MethodPost, "/api/v1/releases/activate", map[string]any{
		"namespace": map[string]any{"env": "prod", "app": "app"}, "name": "runtime", "version": 1, "schema_version": 1,
		"expected_current_version": 0,
	})
	mustStatus(t, w, http.StatusConflict)
	if errCode(t, w) != "aborted" {
		t.Fatalf("code = %s", errCode(t, w))
	}
}

func TestSecretsLifecycle(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	secretValue := []byte("s3cr3t-value")
	b64 := base64.StdEncoding.EncodeToString(secretValue)

	w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "stripe-api-key",
		"value_base64": b64, "content_type": "text/plain",
	})
	mustStatus(t, w, http.StatusOK)

	// Metadata (no value).
	w = e.admin(http.MethodGet, "/api/v1/secrets/metadata?env=prod&app=gradethis&key=stripe-api-key", nil)
	mustStatus(t, w, http.StatusOK)
	sec, _ := decodeBody(t, w)["secret"].(map[string]any)
	if sec["key"] != "stripe-api-key" {
		t.Fatalf("secret meta = %v", sec)
	}
	if _, leaked := sec["value"]; leaked {
		t.Fatalf("metadata leaked a value field")
	}

	// List.
	w = e.admin(http.MethodGet, "/api/v1/secrets?env=prod&app=gradethis", nil)
	mustStatus(t, w, http.StatusOK)
	if len(decodeBody(t, w)["secrets"].([]any)) != 1 {
		t.Fatalf("secrets list len")
	}

	// Reveal round-trips the plaintext.
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{"env": "prod", "app": "gradethis", "key": "stripe-api-key"})
	mustStatus(t, w, http.StatusOK)
	rev := decodeBody(t, w)
	if rev["key"] != "stripe-api-key" {
		t.Fatalf("reveal ref = %v", rev)
	}
	got, err := base64.StdEncoding.DecodeString(rev["value_base64"].(string))
	if err != nil || string(got) != string(secretValue) {
		t.Fatalf("reveal = %q (%v)", got, err)
	}

	// New version, then promote back to v1.
	w = e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "stripe-api-key",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("v2")),
	})
	mustStatus(t, w, http.StatusOK)
	w = e.admin(http.MethodPost, "/api/v1/secrets/promote", map[string]any{"env": "prod", "app": "gradethis", "key": "stripe-api-key", "version": 1})
	mustStatus(t, w, http.StatusOK)
	pr := decodeBody(t, w)
	if pr["current_version"].(float64) != 1 || pr["previous_version"].(float64) != 2 {
		t.Fatalf("promote = %v", pr)
	}

	// Disable then reveal -> 412.
	w = e.admin(http.MethodPost, "/api/v1/secrets/disable", map[string]any{"env": "prod", "app": "gradethis", "key": "stripe-api-key", "version": 1})
	mustStatus(t, w, http.StatusOK)
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{"env": "prod", "app": "gradethis", "key": "stripe-api-key", "version": 1})
	mustStatus(t, w, http.StatusPreconditionFailed)

	// Destroy v2 then reveal -> 412.
	w = e.admin(http.MethodPost, "/api/v1/secrets/destroy", map[string]any{"env": "prod", "app": "gradethis", "key": "stripe-api-key", "version": 2})
	mustStatus(t, w, http.StatusOK)
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{"env": "prod", "app": "gradethis", "key": "stripe-api-key", "version": 2})
	mustStatus(t, w, http.StatusPreconditionFailed)

	// Delete.
	w = e.admin(http.MethodDelete, "/api/v1/secrets?env=prod&app=gradethis&key=stripe-api-key", nil)
	mustStatus(t, w, http.StatusOK)
}

func TestCreateOnlySecretRejectsExistingKey(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	body := map[string]any{
		"env": "prod", "app": "gradethis", "key": "stripe-api-key",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("original")),
		"create_only":  true,
	}

	w := e.admin(http.MethodPost, "/api/v1/secrets", body)
	mustStatus(t, w, http.StatusOK)
	created := decodeBody(t, w)
	revision := uint64(created["revision"].(float64))
	body["value_base64"] = base64.StdEncoding.EncodeToString([]byte("replacement"))
	w = e.admin(http.MethodPost, "/api/v1/secrets", body)
	mustStatus(t, w, http.StatusConflict)
	if got := errCode(t, w); got != "already_exists" {
		t.Fatalf("error code = %q, want already_exists", got)
	}

	w = e.admin(http.MethodGet, "/api/v1/secrets/metadata?env=prod&app=gradethis&key=stripe-api-key", nil)
	mustStatus(t, w, http.StatusOK)
	secret := decodeBody(t, w)["secret"].(map[string]any)
	if got := len(secret["versions"].([]any)); got != 1 {
		t.Fatalf("versions = %d, want 1", got)
	}
	if e.store.revision != revision {
		t.Fatalf("revision = %d, want unchanged %d", e.store.revision, revision)
	}
	value, err := e.svc.GetSecret(context.Background(), core.Principal{
		Identity: domain.Identity{Name: "admin", Kind: domain.IdentityKindAdmin},
		Method:   domain.AuthMethodToken,
	}, domain.Ref{NS: domain.NamespaceRef{Env: "prod", App: "gradethis"}, Key: "stripe-api-key"}, 0, "", "")
	if err != nil || string(value.Value) != "original" {
		t.Fatalf("original token read = %q, %v", value.Value, err)
	}
}

func TestBoundRevealRequiresBindingKey(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const bindingKey = "binding-key-a-0123456789-0123456789"
	w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "bound",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("v")),
		"binding_key":  bindingKey,
	})
	mustStatus(t, w, http.StatusOK)
	const token = "obsolete-token"
	body := map[string]any{"env": "prod", "app": "gradethis", "key": "bound"}

	// Reveal does not accept the per-secret access token. Strict decoding keeps
	// legacy clients from needlessly transmitting that sensitive credential.
	legacyBody := map[string]any{
		"env": "prod", "app": "gradethis", "key": "bound", "secret_token": token,
	}
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", legacyBody)
	mustStatus(t, w, http.StatusBadRequest)
	if got := errCode(t, w); got != "invalid_argument" {
		t.Fatalf("legacy secret_token code = %s, want invalid_argument", got)
	}

	// Missing and wrong binding keys collapse to the same generic boundary
	// response. The independently minted access token is not needed on the
	// audited admin reveal path.
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", body)
	mustStatus(t, w, http.StatusInternalServerError)
	missingBody := w.Body.String()
	if errCode(t, w) != "internal" {
		t.Fatalf("missing-binding-key code = %s", errCode(t, w))
	}

	// Neither the per-secret token nor a similarly named header can substitute
	// for the operation-local binding key.
	w = e.do(http.MethodPost, "/api/v1/secrets/reveal", body, map[string]string{
		"Authorization":      "Bearer " + e.adminToken,
		"X-KMS-Secret-Token": token,
	})
	mustStatus(t, w, http.StatusInternalServerError)
	if w.Body.String() != missingBody {
		t.Fatalf("header and missing binding keys produced distinguishable responses: %q != %q", missingBody, w.Body.String())
	}

	body["binding_key"] = "wrong-binding-key-0123456789-012345"
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", body)
	mustStatus(t, w, http.StatusInternalServerError)
	if w.Body.String() != missingBody {
		t.Fatalf("missing and wrong binding keys produced distinguishable responses: %q != %q", missingBody, w.Body.String())
	}

	body["binding_key"] = bindingKey
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", body)
	mustStatus(t, w, http.StatusOK)
	got := decodeBody(t, w)
	if got["value_base64"] != base64.StdEncoding.EncodeToString([]byte("v")) {
		t.Fatalf("revealed value = %v, want base64 plaintext", got["value_base64"])
	}
	if cacheControl := w.Header().Get("Cache-Control"); cacheControl != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cacheControl)
	}
}

func TestSecretWritesFreelyAlternateBindingAndRejectLegacyFields(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const (
		keyA = "binding-key-a-0123456789-0123456789"
		keyB = "binding-key-b-0123456789-0123456789"
	)
	create := map[string]any{
		"env": "prod", "app": "gradethis", "key": "bound-update",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("v1")),
		"binding_key":  keyA,
	}
	w := e.admin(http.MethodPost, "/api/v1/secrets", create)
	mustStatus(t, w, http.StatusOK)

	// The next version may be unbound even though v1 is bound; no prior
	// binding key or access token is a write credential in the 0.3 contract.
	update := map[string]any{
		"env": "prod", "app": "gradethis", "key": "bound-update",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("v2")),
	}
	w = e.admin(http.MethodPost, "/api/v1/secrets", update)
	mustStatus(t, w, http.StatusOK)

	update["value_base64"] = base64.StdEncoding.EncodeToString([]byte("v3"))
	update["binding_key"] = keyB
	w = e.admin(http.MethodPost, "/api/v1/secrets", update)
	mustStatus(t, w, http.StatusOK)

	// Removed greenfield fields are unknown rather than silently accepted.
	legacy := maps.Clone(update)
	legacy["client_bound"] = true
	w = e.admin(http.MethodPost, "/api/v1/secrets", legacy)
	mustStatus(t, w, http.StatusBadRequest)
	delete(legacy, "client_bound")
	legacy["secret_token"] = "obsolete-write-credential"
	w = e.admin(http.MethodPost, "/api/v1/secrets", legacy)
	mustStatus(t, w, http.StatusBadRequest)

	for _, tc := range []struct {
		version uint64
		key     string
		want    string
	}{
		{version: 1, key: keyA, want: "v1"},
		{version: 2, want: "v2"},
		{version: 3, key: keyB, want: "v3"},
	} {
		w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
			"env": "prod", "app": "gradethis", "key": "bound-update",
			"version": tc.version, "binding_key": tc.key,
		})
		mustStatus(t, w, http.StatusOK)
		if got := decodeBody(t, w)["value_base64"]; got != base64.StdEncoding.EncodeToString([]byte(tc.want)) {
			t.Fatalf("v%d plaintext = %v", tc.version, got)
		}
	}

	// Metadata must carry protection per exact version, while the summary
	// follows the version selected by current. Promoting the unbound v2 must not
	// leave the summary stuck on the most recently written bound v3.
	assertProtection := func(wantCurrentBound bool) {
		t.Helper()
		w = e.admin(http.MethodGet, "/api/v1/secrets/metadata?env=prod&app=gradethis&key=bound-update", nil)
		mustStatus(t, w, http.StatusOK)
		secret := decodeBody(t, w)["secret"].(map[string]any)
		if got := secret["bound"]; got != wantCurrentBound {
			t.Fatalf("current bound = %v, want %v", got, wantCurrentBound)
		}
		versions := secret["versions"].([]any)
		wantBound := []bool{true, false, true}
		if len(versions) != len(wantBound) {
			t.Fatalf("version metadata = %v", versions)
		}
		for i, raw := range versions {
			version := raw.(map[string]any)
			if version["version"] != float64(i+1) || version["bound"] != wantBound[i] {
				t.Fatalf("version %d metadata = %v", i+1, version)
			}
		}
	}
	assertProtection(true)
	w = e.admin(http.MethodPost, "/api/v1/secrets/promote", map[string]any{
		"env": "prod", "app": "gradethis", "key": "bound-update", "version": 2,
	})
	mustStatus(t, w, http.StatusOK)
	assertProtection(false)
}

func TestSecretBindingLifecyclePreviewCASRotateAndPurge(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const (
		keyA = "binding-key-a-0123456789-0123456789"
		keyB = "binding-key-b-0123456789-0123456789"
		keyC = "binding-key-c-0123456789-0123456789"
	)
	put := func(value, bindingKey string) {
		t.Helper()
		w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
			"env": "prod", "app": "gradethis", "key": "cohort",
			"value_base64": base64.StdEncoding.EncodeToString([]byte(value)),
			"binding_key":  bindingKey,
		})
		mustStatus(t, w, http.StatusOK)
	}
	put("v1", keyA)
	put("v2", keyA)
	put("v3", keyB)
	promoted := e.admin(http.MethodPost, "/api/v1/secrets/promote", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort", "version": 2,
	})
	mustStatus(t, promoted, http.StatusOK)
	assertExactMetadata := func(wantBound []bool, wantState []string) {
		t.Helper()
		metadata := e.admin(http.MethodGet, "/api/v1/secrets/metadata?env=prod&app=gradethis&key=cohort", nil)
		mustStatus(t, metadata, http.StatusOK)
		versions := decodeBody(t, metadata)["secret"].(map[string]any)["versions"].([]any)
		if len(versions) != len(wantBound) || len(versions) != len(wantState) {
			t.Fatalf("version metadata = %v", versions)
		}
		for i, raw := range versions {
			version := raw.(map[string]any)
			if version["version"] != float64(i+1) || version["bound"] != wantBound[i] || version["state"] != wantState[i] {
				t.Fatalf("version %d metadata = %v", i+1, version)
			}
		}
	}

	previewRequest := map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort",
		"anchor_version": 2, "binding_key": keyA,
	}
	w := e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/preview", previewRequest)
	mustStatus(t, w, http.StatusOK)
	preview := decodeBody(t, w)
	affected := preview["affected_versions"].([]any)
	if len(affected) != 2 || affected[0] != float64(1) || affected[1] != float64(2) {
		t.Fatalf("preview affected_versions = %v, want [1 2]", affected)
	}
	revision := uint64(preview["revision"].(float64))
	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-key/rotate", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort",
		"expected_current_version": 2, "binding_key": keyA, "new_binding_key": keyA,
	})
	mustStatus(t, w, http.StatusBadRequest)
	if got := errCode(t, w); got != "invalid_argument" {
		t.Fatalf("no-op rotation error code = %q, want invalid_argument", got)
	}

	// Rotation accepts only the mandatory current-version guard. Old cohort
	// preview guards are rejected by strict JSON decoding.
	guardBase := map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort",
		"expected_current_version": 2, "binding_key": keyA, "new_binding_key": keyC,
	}
	for name, fields := range map[string]map[string]any{
		"versions only":   {"expected_affected_versions": []uint64{1, 2}},
		"revision only":   {"expected_revision": revision},
		"misspelled both": {"expectedRevision": revision, "expectedAffectedVersions": []uint64{1, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			request := maps.Clone(guardBase)
			maps.Copy(request, fields)
			guarded := e.admin(http.MethodPost, "/api/v1/secrets/binding-key/rotate", request)
			mustStatus(t, guarded, http.StatusBadRequest)
			if got := errCode(t, guarded); got != "invalid_argument" {
				t.Fatalf("error code = %q", got)
			}
		})
	}
	explicitZero := maps.Clone(guardBase)
	explicitZero["expected_current_version"] = uint64(0)
	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-key/rotate", explicitZero)
	mustStatus(t, w, http.StatusBadRequest)
	if got := errCode(t, w); got != "invalid_argument" {
		t.Fatalf("explicit-zero guard code = %q, want invalid_argument", got)
	}

	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-key/rotate", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort",
		"expected_current_version": 2, "binding_key": keyA, "new_binding_key": keyC,
	})
	mustStatus(t, w, http.StatusOK)
	rotated := decodeBody(t, w)
	if rotated["current_version"] != float64(4) || rotated["previous_version"] != float64(2) {
		t.Fatalf("rotation response = %v", rotated)
	}
	assertExactMetadata([]bool{true, true, true, true}, []string{domain.StateEnabled, domain.StateEnabled, domain.StateEnabled, domain.StateEnabled})

	// Historical material remains under the old key; only the new current uses
	// the replacement key.
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort", "version": 1, "binding_key": keyA,
	})
	mustStatus(t, w, http.StatusOK)
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort", "version": 4, "binding_key": keyC,
	})
	mustStatus(t, w, http.StatusOK)

	previewRequest["binding_key"] = keyA
	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/preview", previewRequest)
	mustStatus(t, w, http.StatusOK)
	preview = decodeBody(t, w)
	revision = uint64(preview["revision"].(float64))

	// Even a client explicitly delegated secret:destroy cannot invoke the
	// irreversible purge operation; administrator identity is mandatory.
	if _, err := e.store.CreatePolicy(context.Background(), domain.Policy{
		Name: "delegated-secret-destroy", Subject: "client",
		Allow: []domain.PolicyRule{{Operation: domain.OpSecretDestroy, Env: "prod", App: "gradethis"}},
	}); err != nil {
		t.Fatalf("seed delegated destroy policy: %v", err)
	}
	deniedPurge := e.client(http.MethodPost, "/api/v1/secrets/binding-cohort/purge", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort",
		"anchor_version": 2, "binding_key": keyA,
		"expected_revision": revision, "expected_affected_versions": []uint64{1, 2},
	})
	mustStatus(t, deniedPurge, http.StatusForbidden)
	if got := errCode(t, deniedPurge); got != "permission_denied" {
		t.Fatalf("delegated purge code = %q", got)
	}
	unguardedPurge := e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/purge", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort",
		"anchor_version": 2, "binding_key": keyA,
	})
	mustStatus(t, unguardedPurge, http.StatusBadRequest)
	if got := errCode(t, unguardedPurge); got != "invalid_argument" {
		t.Fatalf("unguarded purge code = %q, want invalid_argument", got)
	}

	// Any intervening revision makes the confirmation stale and aborts before
	// destruction, even when the cryptographic cohort itself is unchanged.
	w = e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "revision-bump", "value": "x",
	})
	mustStatus(t, w, http.StatusOK)
	purge := map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort",
		"anchor_version": 2, "binding_key": keyA,
		"expected_revision": revision, "expected_affected_versions": []uint64{1, 2},
	}
	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/purge", purge)
	mustStatus(t, w, http.StatusConflict)
	if errCode(t, w) != "aborted" {
		t.Fatalf("stale purge code = %s", errCode(t, w))
	}

	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/preview", previewRequest)
	mustStatus(t, w, http.StatusOK)
	preview = decodeBody(t, w)
	purge["expected_revision"] = uint64(preview["revision"].(float64))
	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/purge", purge)
	mustStatus(t, w, http.StatusOK)

	for _, version := range []uint64{1, 2} {
		w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
			"env": "prod", "app": "gradethis", "key": "cohort", "version": version, "binding_key": keyA,
		})
		mustStatus(t, w, http.StatusPreconditionFailed)
	}
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cohort", "version": 3, "binding_key": keyB,
	})
	mustStatus(t, w, http.StatusOK)
	assertExactMetadata([]bool{false, false, true, true}, []string{domain.StateDestroyed, domain.StateDestroyed, domain.StateEnabled, domain.StateEnabled})
	metadata := e.admin(http.MethodGet, "/api/v1/secrets/metadata?env=prod&app=gradethis&key=cohort", nil)
	mustStatus(t, metadata, http.StatusOK)
	if got := decodeBody(t, metadata)["secret"].(map[string]any)["bound"]; got != true {
		t.Fatalf("current projection bound = %v, want true", got)
	}
	e.store.mu.Lock()
	audits := slices.Clone(e.store.audit)
	e.store.mu.Unlock()
	foundPurgeAudit := false
	for _, audit := range audits {
		if audit.EventType == "secret.binding_cohort.purge" && audit.Decision == "allow" {
			foundPurgeAudit = true
			if audit.ResourceVersion != 2 || audit.Metadata != `{"affected_versions":[1,2]}` {
				t.Fatalf("bound purge audit = %+v", audit)
			}
		}
	}
	if !foundPurgeAudit {
		t.Fatal("missing bound purge allow audit")
	}
}

func TestSecretBindingManagementRequiresDedicatedPolicyOperation(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis", "token")
	const bindingKey = "binding-key-a-0123456789-0123456789"
	put := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "binding-authz",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("value")),
	})
	mustStatus(t, put, http.StatusOK)
	if _, err := e.store.CreatePolicy(context.Background(), domain.Policy{
		Name: "writer", Subject: "client",
		Allow: []domain.PolicyRule{{Operation: domain.OpSecretWrite, Env: "prod", App: "gradethis"}},
	}); err != nil {
		t.Fatal(err)
	}
	request := map[string]any{
		"env": "prod", "app": "gradethis", "key": "binding-authz",
		"expected_current_version": 1, "binding_key": bindingKey,
	}
	denied := e.client(http.MethodPost, "/api/v1/secrets/bind", request)
	mustStatus(t, denied, http.StatusForbidden)
	if errCode(t, denied) != "permission_denied" {
		t.Fatalf("secret:write denial = %s", denied.Body.String())
	}
	if _, err := e.store.CreatePolicy(context.Background(), domain.Policy{
		Name: "binding-manager", Subject: "client",
		Allow: []domain.PolicyRule{{Operation: domain.OpSecretBindingManage, Env: "prod", App: "gradethis"}},
	}); err != nil {
		t.Fatal(err)
	}
	allowed := e.client(http.MethodPost, "/api/v1/secrets/bind", request)
	mustStatus(t, allowed, http.StatusOK)
	e.store.mu.Lock()
	audits := slices.Clone(e.store.audit)
	e.store.mu.Unlock()
	count := 0
	for _, audit := range audits {
		if audit.EventType != "secret.bind" || audit.Decision != "allow" {
			continue
		}
		count++
		if audit.ActorIdentity != "client" || audit.ResourceNamespaceID == 0 || audit.ResourceKey != "binding-authz" ||
			audit.Metadata != `{"affected_versions":[1,2]}` || strings.Contains(audit.Metadata, bindingKey) {
			t.Fatalf("unsafe bind allow audit = %+v", audit)
		}
	}
	if count != 1 {
		t.Fatalf("bind allow audit count = %d, want 1", count)
	}
}

func TestSecretBindingHTTPAuditFailureRollsBack(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	put := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "binding-audit-rollback",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("value")),
	})
	mustStatus(t, put, http.StatusOK)
	ref := domain.Ref{NS: domain.NamespaceRef{Env: "prod", App: "gradethis"}, Key: "binding-audit-rollback"}
	e.store.mu.Lock()
	before := cloneBindingVersion(e.store.secrets[refKey(ref)].versions[1])
	beforeRevision := e.store.revision
	e.store.auditErr = context.Canceled
	e.store.mu.Unlock()

	response := e.admin(http.MethodPost, "/api/v1/secrets/bind", map[string]any{
		"env": "prod", "app": "gradethis", "key": "binding-audit-rollback",
		"expected_current_version": 1, "binding_key": "binding-key-a-0123456789-0123456789",
	})
	mustStatus(t, response, http.StatusPreconditionFailed)
	if errCode(t, response) != "failed_precondition" {
		t.Fatalf("audit failure response = %s", response.Body.String())
	}
	e.store.mu.Lock()
	after := cloneBindingVersion(e.store.secrets[refKey(ref)].versions[1])
	_, created := e.store.secrets[refKey(ref)].versions[2]
	afterRevision := e.store.revision
	e.store.mu.Unlock()
	if !reflect.DeepEqual(after, before) || created || afterRevision != beforeRevision {
		t.Fatalf("audit failure mutated version or revision: before=%+v/%d after=%+v/%d", before, beforeRevision, after, afterRevision)
	}
}

func TestPurgeCleanupPendingMapsAcrossHTTP(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const bindingKey = "binding-key-a-0123456789-0123456789"
	w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cleanup-pending",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("value")),
		"binding_key":  bindingKey,
	})
	mustStatus(t, w, http.StatusOK)
	e.store.setPurgeResultErr(storage.ErrPurgeCleanupPending)
	preview := e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/preview", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cleanup-pending",
		"anchor_version": 1, "binding_key": bindingKey,
	})
	mustStatus(t, preview, http.StatusOK)
	guard := decodeBody(t, preview)

	w = e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/purge", map[string]any{
		"env": "prod", "app": "gradethis", "key": "cleanup-pending",
		"anchor_version": 1, "binding_key": bindingKey,
		"expected_revision": guard["revision"], "expected_affected_versions": guard["affected_versions"],
	})
	mustStatus(t, w, http.StatusServiceUnavailable)
	body := decodeBody(t, w)["error"].(map[string]any)
	if body["code"] != "purge_cleanup_pending" || body["message"] != storage.ErrPurgeCleanupPending.Error() {
		t.Fatalf("cleanup-pending body = %v", body)
	}

	e.store.mu.Lock()
	version := e.store.secrets[refKey(domain.Ref{NS: domain.NamespaceRef{Env: "prod", App: "gradethis"}, Key: "cleanup-pending"})].versions[1]
	e.store.mu.Unlock()
	if version.State != domain.StateDestroyed || len(version.Ciphertext) != 0 {
		t.Fatalf("cleanup-pending purge did not logically commit: %+v", version)
	}
}

func TestSecretBindAndUnbindCreateNewCurrentVersions(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const bindingKey = "binding-key-a-0123456789-0123456789"
	w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "exact",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("plaintext")),
	})
	mustStatus(t, w, http.StatusOK)
	assertVersionBound := func(want []bool, current float64) {
		t.Helper()
		metadata := e.admin(http.MethodGet, "/api/v1/secrets/metadata?env=prod&app=gradethis&key=exact", nil)
		mustStatus(t, metadata, http.StatusOK)
		secret := decodeBody(t, metadata)["secret"].(map[string]any)
		versions := secret["versions"].([]any)
		if secret["bound"] != want[len(want)-1] || len(versions) != len(want) || secret["labels"].(map[string]any)["current"] != current {
			t.Fatalf("metadata after bound=%v: %v", want, secret)
		}
		for i, bound := range want {
			if versions[i].(map[string]any)["bound"] != bound {
				t.Fatalf("version %d metadata = %v", i+1, versions[i])
			}
		}
	}

	w = e.admin(http.MethodPost, "/api/v1/secrets/bind", map[string]any{
		"env": "prod", "app": "gradethis", "key": "exact", "expected_current_version": 1, "binding_key": bindingKey,
	})
	mustStatus(t, w, http.StatusOK)
	if got := decodeBody(t, w); got["current_version"] != float64(2) || got["previous_version"] != float64(1) {
		t.Fatalf("bind response = %v", got)
	}
	assertVersionBound([]bool{false, true}, 2)
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
		"env": "prod", "app": "gradethis", "key": "exact", "version": 2, "binding_key": bindingKey,
	})
	mustStatus(t, w, http.StatusOK)

	w = e.admin(http.MethodPost, "/api/v1/secrets/unbind", map[string]any{
		"env": "prod", "app": "gradethis", "key": "exact", "expected_current_version": 2, "binding_key": bindingKey,
	})
	mustStatus(t, w, http.StatusOK)
	if got := decodeBody(t, w); got["current_version"] != float64(3) || got["previous_version"] != float64(2) {
		t.Fatalf("unbind response = %v", got)
	}
	assertVersionBound([]bool{false, true, false}, 3)
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
		"env": "prod", "app": "gradethis", "key": "exact", "version": 3,
	})
	mustStatus(t, w, http.StatusOK)
}

func TestSecretBindingUnlockFailuresAreIndistinguishable(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const (
		bindingKey = "binding-key-a-0123456789-0123456789"
		wrongKey   = "binding-key-b-0123456789-0123456789"
		newKey     = "binding-key-c-0123456789-0123456789"
	)
	w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "credential-errors",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("plaintext")),
		"binding_key":  bindingKey,
	})
	mustStatus(t, w, http.StatusOK)
	preview := e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/preview", map[string]any{
		"env": "prod", "app": "gradethis", "key": "credential-errors",
		"anchor_version": 1, "binding_key": bindingKey,
	})
	mustStatus(t, preview, http.StatusOK)
	guard := decodeBody(t, preview)

	operations := []struct {
		name string
		path string
		body map[string]any
	}{
		{name: "unbind", path: "/api/v1/secrets/unbind", body: map[string]any{"expected_current_version": uint64(1)}},
		{name: "preview", path: "/api/v1/secrets/binding-cohort/preview", body: map[string]any{"anchor_version": uint64(1)}},
		{name: "rotate", path: "/api/v1/secrets/binding-key/rotate", body: map[string]any{"expected_current_version": uint64(1), "new_binding_key": newKey}},
		{name: "purge", path: "/api/v1/secrets/binding-cohort/purge", body: map[string]any{
			"anchor_version": uint64(1), "expected_revision": guard["revision"],
			"expected_affected_versions": guard["affected_versions"],
		}},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			base := map[string]any{"env": "prod", "app": "gradethis", "key": "credential-errors"}
			maps.Copy(base, operation.body)
			var wantBody string
			for _, credential := range []string{"", "short", wrongKey} {
				request := maps.Clone(base)
				if credential != "" {
					request["binding_key"] = credential
				}
				got := e.admin(http.MethodPost, operation.path, request)
				mustStatus(t, got, http.StatusInternalServerError)
				if code := errCode(t, got); code != "internal" {
					t.Fatalf("credential %q code = %q", credential, code)
				}
				if strings.Contains(got.Body.String(), credential) && credential != "" {
					t.Fatalf("response echoed binding key %q: %s", credential, got.Body.String())
				}
				if wantBody == "" {
					wantBody = got.Body.String()
				} else if got.Body.String() != wantBody {
					t.Fatalf("credential failures differ: %q != %q", got.Body.String(), wantBody)
				}
			}
		})
	}
}

func TestOversizedBindingKeyIsRejectedAndRedactedAcrossHTTP(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const bindingKey = "binding-key-a-0123456789-0123456789"
	put := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "oversized-binding-key",
		"value_base64": base64.StdEncoding.EncodeToString([]byte("value")), "binding_key": bindingKey,
	})
	mustStatus(t, put, http.StatusOK)
	oversized := strings.Repeat("http-binding-size-canary-", 45)
	got := e.admin(http.MethodPost, "/api/v1/secrets/binding-cohort/preview", map[string]any{
		"env": "prod", "app": "gradethis", "key": "oversized-binding-key",
		"anchor_version": uint64(1), "binding_key": oversized,
	})
	mustStatus(t, got, http.StatusBadRequest)
	if code := errCode(t, got); code != "invalid_argument" {
		t.Fatalf("error code = %q, want invalid_argument", code)
	}
	if strings.Contains(got.Body.String(), oversized) || strings.Contains(got.Body.String(), "size-canary") {
		t.Fatalf("HTTP error reflected binding key: %s", got.Body.String())
	}
}

func TestSecretUnboundVersionsPreviewAndGuardedPurge(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	const bindingKey = "binding-key-a-0123456789-0123456789"
	put := func(value, key string) {
		t.Helper()
		w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
			"env": "prod", "app": "gradethis", "key": "unbound-purge",
			"value_base64": base64.StdEncoding.EncodeToString([]byte(value)), "binding_key": key,
		})
		mustStatus(t, w, http.StatusOK)
	}
	put("v1", "")
	put("v2", bindingKey)
	put("v3", "")
	previewBody := map[string]any{"env": "prod", "app": "gradethis", "key": "unbound-purge"}
	w := e.admin(http.MethodPost, "/api/v1/secrets/unbound-versions/preview", previewBody)
	mustStatus(t, w, http.StatusOK)
	preview := decodeBody(t, w)
	if got := preview["affected_versions"].([]any); len(got) != 2 || got[0] != float64(1) || got[1] != float64(3) {
		t.Fatalf("preview affected versions = %v", got)
	}
	if _, err := e.store.CreatePolicy(context.Background(), domain.Policy{Name: "delegated-destroy", Subject: "client", Allow: []domain.PolicyRule{{Operation: domain.OpSecretDestroy, Env: "prod", App: "gradethis"}}}); err != nil {
		t.Fatalf("policy: %v", err)
	}
	w = e.client(http.MethodPost, "/api/v1/secrets/unbound-versions/preview", previewBody)
	mustStatus(t, w, http.StatusForbidden)
	w = e.admin(http.MethodPost, "/api/v1/secrets/unbound-versions/purge", map[string]any{
		"env": "prod", "app": "gradethis", "key": "unbound-purge",
		"expected_revision": uint64(preview["revision"].(float64)), "expected_affected_versions": []uint64{1},
	})
	mustStatus(t, w, http.StatusConflict)
	w = e.admin(http.MethodPost, "/api/v1/secrets/unbound-versions/purge", map[string]any{
		"env": "prod", "app": "gradethis", "key": "unbound-purge",
		"expected_revision": uint64(preview["revision"].(float64)), "expected_affected_versions": []uint64{1, 3},
	})
	mustStatus(t, w, http.StatusOK)
	if got := decodeBody(t, w)["affected_versions"].([]any); len(got) != 2 || got[0] != float64(1) || got[1] != float64(3) {
		t.Fatalf("purged versions = %v", got)
	}
	w = e.admin(http.MethodPost, "/api/v1/secrets/reveal", map[string]any{
		"env": "prod", "app": "gradethis", "key": "unbound-purge", "version": 2, "binding_key": bindingKey,
	})
	mustStatus(t, w, http.StatusOK)
	e.store.mu.Lock()
	audits := slices.Clone(e.store.audit)
	e.store.mu.Unlock()
	found := false
	for _, audit := range audits {
		if audit.EventType != "secret.unbound_versions.purge" || audit.Decision != "allow" {
			continue
		}
		found = true
		if audit.ResourceVersion != 1 || audit.Metadata != `{"affected_versions":[1,3]}` {
			t.Fatalf("unbound purge audit = %+v", audit)
		}
	}
	if !found {
		t.Fatal("missing unbound purge allow audit")
	}
}

func TestSecretInvalidBase64(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	w := e.admin(http.MethodPost, "/api/v1/secrets", map[string]any{
		"env": "prod", "app": "gradethis", "key": "x", "value_base64": "!!!not base64!!!",
	})
	mustStatus(t, w, http.StatusBadRequest)
	if errCode(t, w) != "invalid_argument" {
		t.Fatalf("code = %s", errCode(t, w))
	}
}

func TestPolicies(t *testing.T) {
	e := newTestEnv(t)
	policy := map[string]any{
		"policy": map[string]any{
			"name": "reader", "subject": "client",
			"allow": []map[string]any{{"operation": "secret:read", "env": "prod", "app": "gradethis"}},
		},
	}
	w := e.admin(http.MethodPost, "/api/v1/policies", policy)
	mustStatus(t, w, http.StatusOK)
	created, _ := decodeBody(t, w)["policy"].(map[string]any)
	if created["name"] != "reader" {
		t.Fatalf("policy = %v", created)
	}
	rule := created["allow"].([]any)[0].(map[string]any)
	if rule["operation"] != "secret:read" || rule["env"] != "prod" || rule["app"] != "gradethis" {
		t.Fatalf("rule = %v", rule)
	}
	if _, ok := rule["key"]; ok {
		t.Fatalf("policy rule unexpectedly carries a key field: %v", rule)
	}

	w = e.admin(http.MethodGet, "/api/v1/policies", nil)
	mustStatus(t, w, http.StatusOK)
	if len(decodeBody(t, w)["policies"].([]any)) != 1 {
		t.Fatalf("policies len")
	}

	// Client (non-admin) cannot list policies -> 403.
	w = e.client(http.MethodGet, "/api/v1/policies", nil)
	mustStatus(t, w, http.StatusForbidden)
	if errCode(t, w) != "permission_denied" {
		t.Fatalf("code = %s", errCode(t, w))
	}

	w = e.admin(http.MethodDelete, "/api/v1/policies?name=reader", nil)
	mustStatus(t, w, http.StatusOK)
}

func TestExternalMTLSAdminAPI(t *testing.T) {
	e := newTestEnv(t)
	const status = "/api/v1/external-mtls"
	const toggle = "/api/v1/identities/billing-api/external-mtls"
	const identities = "/api/v1/identities"
	mustStatus(t, e.client(http.MethodGet, status, nil), http.StatusForbidden)
	w := e.admin(http.MethodGet, status, nil)
	mustStatus(t, w, http.StatusOK)
	if anchors, ok := decodeBody(t, w)["anchors"].([]any); !ok || len(anchors) != 0 {
		t.Fatalf("expected empty anchors array: %s", w.Body.String())
	}
	const diagnostic = "anchor prod: invalid CA bundle"
	e.svc.SetExternalMTLSReloadError(diagnostic)
	w = e.admin(http.MethodGet, status, nil)
	mustStatus(t, w, http.StatusOK)
	if state := decodeBody(t, w); state["last_reload_error"] != diagnostic || state["error"] != "" {
		t.Fatalf("expected a separate automatic reload error: %s", w.Body.String())
	}
	e.svc.SetExternalMTLSReloadError("")
	w = e.admin(http.MethodGet, status, nil)
	mustStatus(t, w, http.StatusOK)
	if _, stale := decodeBody(t, w)["last_reload_error"]; stale {
		t.Fatalf("stale reload error: %s", w.Body.String())
	}
	w = e.admin(http.MethodPost, identities, map[string]any{
		"name": "billing-api", "kind": "client", "auth_methods": []string{"external-mtls"},
	})
	mustStatus(t, w, http.StatusOK)
	doc := decodeBody(t, w)
	if doc["identity"].(map[string]any)["external_mtls"] != true || doc["token"] != nil || doc["cert"] != nil {
		t.Fatal("expected opt-in without a local credential")
	}
	for _, body := range []map[string]any{{}, {"enabled": nil}, {"enabled": "false"}} {
		mustStatus(t, e.admin(http.MethodPost, toggle, body), http.StatusBadRequest)
	}
	mustStatus(t, e.client(http.MethodPost, toggle, map[string]bool{"enabled": false}), http.StatusForbidden)
	for _, enabled := range []bool{false, true} {
		w = e.admin(http.MethodPost, toggle, map[string]bool{"enabled": enabled})
		mustStatus(t, w, http.StatusOK)
		if len(decodeBody(t, w)) != 0 {
			t.Fatal("expected an empty object")
		}
		w = e.admin(http.MethodGet, identities, nil)
		mustStatus(t, w, http.StatusOK)
		var got any
		for _, raw := range decodeBody(t, w)["identities"].([]any) {
			id := raw.(map[string]any)
			if id["name"] == "billing-api" {
				got = id["external_mtls"]
			}
		}
		if got != enabled {
			t.Fatalf("external_mtls = %v, want %t", got, enabled)
		}
	}
}

func TestIdentities(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis", "mtls", "token")

	// Create a client identity with both credentials.
	w := e.admin(http.MethodPost, "/api/v1/identities", map[string]any{
		"name": "svc-a", "kind": "client",
		"namespace":        map[string]any{"env": "prod", "app": "gradethis"},
		"auth_methods":     []string{"token", "mtls"},
		"cert_ttl_seconds": 3600,
	})
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	if tok := body["token"]; tok == nil || tok == "" {
		t.Fatalf("expected token, got %v", body)
	}
	cert, _ := body["cert"].(map[string]any)
	if cert == nil || !strings.Contains(cert["cert_pem"].(string), "BEGIN CERTIFICATE") || !strings.Contains(cert["key_pem"].(string), "BEGIN") {
		t.Fatalf("cert bundle = %v", cert)
	}
	id, _ := body["identity"].(map[string]any)
	nsRef, _ := id["namespace"].(map[string]any)
	if nsRef == nil || nsRef["env"] != "prod" || nsRef["app"] != "gradethis" {
		t.Fatalf("identity namespace = %v", id["namespace"])
	}
	if id["has_token"] != true {
		t.Fatalf("has_token = %v", id["has_token"])
	}

	// Rotate the bearer token.
	w = e.admin(http.MethodPost, "/api/v1/identities/rotate", map[string]any{"name": "svc-a"})
	mustStatus(t, w, http.StatusOK)
	if decodeBody(t, w)["token"] == "" {
		t.Fatalf("rotate returned empty token")
	}

	// Issue an additional certificate, then revoke it by serial.
	w = e.admin(http.MethodPost, "/api/v1/identities/issue-cert", map[string]any{"name": "svc-a", "ttl_seconds": 7200})
	mustStatus(t, w, http.StatusOK)
	issued, _ := decodeBody(t, w)["cert"].(map[string]any)
	serial, _ := issued["serial"].(string)
	if serial == "" {
		t.Fatalf("issue-cert serial empty: %v", issued)
	}
	w = e.admin(http.MethodPost, "/api/v1/identities/revoke-cert", map[string]any{"name": "svc-a", "serial": serial})
	mustStatus(t, w, http.StatusOK)

	// Identity view now shows certs with the revoked one carrying revoked_at.
	w = e.admin(http.MethodGet, "/api/v1/identities", nil)
	mustStatus(t, w, http.StatusOK)
	var found map[string]any
	for _, raw := range decodeBody(t, w)["identities"].([]any) {
		m := raw.(map[string]any)
		if m["name"] == "svc-a" {
			found = m
		}
	}
	if found == nil {
		t.Fatalf("svc-a not listed")
	}
	var sawRevoked bool
	for _, raw := range found["certs"].([]any) {
		c := raw.(map[string]any)
		if c["serial"] == serial && c["revoked_at_unix_ms"].(float64) > 0 {
			sawRevoked = true
		}
	}
	if !sawRevoked {
		t.Fatalf("expected revoked cert in %v", found["certs"])
	}

	// Revoke the whole identity.
	w = e.admin(http.MethodPost, "/api/v1/identities/revoke", map[string]any{"name": "svc-a"})
	mustStatus(t, w, http.StatusOK)
}

func TestIdentityMTLSOnlyHasNoToken(t *testing.T) {
	e := newTestEnv(t)
	w := e.admin(http.MethodPost, "/api/v1/identities", map[string]any{
		"name": "cert-only", "kind": "client", "namespace": nil, "auth_methods": []string{"mtls"},
	})
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	if _, hasToken := body["token"]; hasToken {
		t.Fatalf("mtls-only identity should not receive a token: %v", body)
	}
	if body["cert"] == nil {
		t.Fatalf("expected a cert bundle")
	}
	// Rotate on a cert-only identity -> 412 (no token to rotate).
	w = e.admin(http.MethodPost, "/api/v1/identities/rotate", map[string]any{"name": "cert-only"})
	mustStatus(t, w, http.StatusPreconditionFailed)
}

func TestAuditAndKeys(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "x", "value": "1", "content_type": "integer",
	})

	// Filter by namespace + event type.
	w := e.admin(http.MethodGet, "/api/v1/audit?env=prod&app=gradethis&event_type=parameter.write", nil)
	mustStatus(t, w, http.StatusOK)
	events, _ := decodeBody(t, w)["events"].([]any)
	if len(events) == 0 {
		t.Fatalf("expected audit events")
	}
	ev := events[0].(map[string]any)
	if ev["resource_env"] != "prod" || ev["resource_app"] != "gradethis" || ev["resource_key"] != "x" {
		t.Fatalf("audit event ref = %v", ev)
	}

	w = e.admin(http.MethodGet, "/api/v1/keys", nil)
	mustStatus(t, w, http.StatusOK)
	keys, _ := decodeBody(t, w)["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("keys = %v", keys)
	}
	k := keys[0].(map[string]any)
	if k["id"] != "kek-test" {
		t.Fatalf("key id = %v", k["id"])
	}
	for _, forbidden := range []string{"key_check", "kdf_salt", "material"} {
		if _, leaked := k[forbidden]; leaked {
			t.Fatalf("key metadata leaked %s", forbidden)
		}
	}
}

func TestAuditDecisionFilter(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis", "token", "mtls")
	w := e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "x", "value": "1", "content_type": "integer",
	})
	mustStatus(t, w, http.StatusOK)
	// An unauthorized write by the policy-less client records a deny row.
	w = e.client(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "y", "value": "2", "content_type": "integer",
	})
	mustStatus(t, w, http.StatusForbidden)

	// The decision filter combines with the namespace filter; each returned row
	// must carry the requested decision.
	var wantNSID float64
	auditEventTypes := func(decision string) []string {
		t.Helper()
		query := "/api/v1/audit?env=prod&app=gradethis"
		if decision != "" {
			query += "&decision=" + decision
		}
		w := e.admin(http.MethodGet, query, nil)
		mustStatus(t, w, http.StatusOK)
		events, _ := decodeBody(t, w)["events"].([]any)
		types := make([]string, 0, len(events))
		for _, raw := range events {
			ev := raw.(map[string]any)
			if decision != "" && ev["decision"] != decision {
				t.Fatalf("decision=%s returned a %v row: %v", decision, ev["decision"], ev)
			}
			// Every row here was recorded against the same namespace
			// incarnation (namespace.create carries the id it just minted),
			// so the wire field must be present, nonzero, and identical.
			nsID, ok := ev["resource_namespace_id"].(float64)
			if !ok || nsID == 0 {
				t.Fatalf("event %v resource_namespace_id = %v, want the namespace incarnation", ev["event_type"], ev["resource_namespace_id"])
			}
			if wantNSID == 0 {
				wantNSID = nsID
			} else if nsID != wantNSID {
				t.Fatalf("event %v resource_namespace_id = %v, want %v", ev["event_type"], nsID, wantNSID)
			}
			types = append(types, ev["event_type"].(string))
		}
		return types
	}

	if got := auditEventTypes("deny"); strings.Join(got, ",") != "authz.denial" {
		t.Fatalf("decision=deny event types = %v, want [authz.denial]", got)
	}
	if got := auditEventTypes("allow"); strings.Join(got, ",") != "namespace.create,parameter.write" {
		t.Fatalf("decision=allow event types = %v, want the namespace and parameter writes", got)
	}
	if got := auditEventTypes("error"); len(got) != 0 {
		t.Fatalf("decision=error event types = %v, want none", got)
	}
	if got := auditEventTypes(""); len(got) != 3 {
		t.Fatalf("unfiltered event types = %v, want all three rows", got)
	}
}

func TestAuditDecisionFilterRejectsUnknownValue(t *testing.T) {
	e := newTestEnv(t)
	for _, decision := range []string{"allowed", "ALLOW", "allow,deny", " allow"} {
		w := e.admin(http.MethodGet, "/api/v1/audit?decision="+url.QueryEscape(decision), nil)
		mustStatus(t, w, http.StatusBadRequest)
		if code := errCode(t, w); code != "invalid_argument" {
			t.Fatalf("decision=%q code = %q, want invalid_argument", decision, code)
		}
	}
}

func TestPartialAuditFilterAppliesNamespaceMethodEligibility(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("stage", "token", "token")
	e.createNS("stage", "mtls")

	policy := map[string]any{"policy": map[string]any{
		"name": "audit-stage", "subject": "client",
		"allow": []map[string]any{{"operation": "admin:audit:read", "env": "stage", "app": "*"}},
	}}
	w := e.admin(http.MethodPost, "/api/v1/policies", policy)
	mustStatus(t, w, http.StatusOK)

	for _, app := range []string{"token", "mtls"} {
		w = e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
			"env": "stage", "app": app, "key": "x", "value": "1", "content_type": "integer",
		})
		mustStatus(t, w, http.StatusOK)
	}

	// The partial env filter remains authorized, but each returned row must also
	// admit the token method used by the delegated caller.
	w = e.client(http.MethodGet, "/api/v1/audit?env=stage&event_type=parameter.write", nil)
	mustStatus(t, w, http.StatusOK)
	events, _ := decodeBody(t, w)["events"].([]any)
	if len(events) != 1 || events[0].(map[string]any)["resource_app"] != "token" {
		t.Fatalf("partial audit events = %v, want only stage/token", events)
	}
}

func TestSubscribers(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("prod", "gradethis")
	e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "gradethis", "key": "x", "value": "1", "content_type": "integer",
	})
	w := e.admin(http.MethodGet, "/api/v1/subscribers", nil)
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	if _, ok := body["current_revision"]; !ok {
		t.Fatalf("missing current_revision")
	}
	if subs, ok := body["subscribers"].([]any); !ok || len(subs) != 0 {
		t.Fatalf("subscribers = %v (noop hub expected empty)", body["subscribers"])
	}
}

// TestNamespaceMethodGate exercises the per-namespace auth-method gate for a
// token-authenticated client bound to an mTLS-only namespace: it is denied until
// the namespace is updated to admit tokens.
func TestNamespaceMethodGate(t *testing.T) {
	e := newTestEnv(t)
	e.createNS("stage", "svc") // default: mtls only

	// Mint a token identity bound to the mtls-only namespace.
	w := e.admin(http.MethodPost, "/api/v1/identities", map[string]any{
		"name": "gated", "kind": "client",
		"namespace":    map[string]any{"env": "stage", "app": "svc"},
		"auth_methods": []string{"token"},
	})
	mustStatus(t, w, http.StatusOK)
	gatedToken, _ := decodeBody(t, w)["token"].(string)
	gatedHdr := map[string]string{"Authorization": "Bearer " + gatedToken}

	// Namespace enumeration is a multi-namespace read: it succeeds but omits
	// metadata for namespaces that do not admit the caller's method.
	w = e.do(http.MethodGet, "/api/v1/namespaces", nil, gatedHdr)
	mustStatus(t, w, http.StatusOK)
	if got := decodeBody(t, w)["namespaces"].([]any); len(got) != 0 {
		t.Fatalf("token caller listed mTLS-only namespace: %v", got)
	}

	// Token method not admitted -> 403 with a method-gate message.
	w = e.do(http.MethodGet, "/api/v1/parameters?env=stage&app=svc", nil, gatedHdr)
	mustStatus(t, w, http.StatusForbidden)
	if errCode(t, w) != "permission_denied" {
		t.Fatalf("code = %s", errCode(t, w))
	}

	// Admit tokens; the home-namespace grant now covers the list.
	w = e.admin(http.MethodPatch, "/api/v1/namespaces", map[string]any{
		"env": "stage", "app": "svc", "description": "", "allowed_auth_methods": []string{"mtls", "token"},
	})
	mustStatus(t, w, http.StatusOK)

	w = e.do(http.MethodGet, "/api/v1/parameters?env=stage&app=svc", nil, gatedHdr)
	mustStatus(t, w, http.StatusOK)
	w = e.do(http.MethodGet, "/api/v1/namespaces", nil, gatedHdr)
	mustStatus(t, w, http.StatusOK)
	if got := decodeBody(t, w)["namespaces"].([]any); len(got) != 1 {
		t.Fatalf("token-admitting namespace list = %v, want one namespace", got)
	}
}

func TestApplicationDashboardHTTPWorkflow(t *testing.T) {
	e := newReleaseTestEnv(t)
	w := e.admin(http.MethodPost, "/api/v1/applications", map[string]any{
		"name": "payments-api", "description": "Payments", "release_name": "runtime",
		"schema_version": 0, "contract": []any{},
	})
	mustStatus(t, w, http.StatusCreated)
	for _, env := range []string{"dev", "prod-gcp"} {
		w = e.admin(http.MethodPost, "/api/v1/namespaces", map[string]any{
			"env": env, "app": "payments-api", "description": "", "allowed_auth_methods": []string{"mtls"},
		})
		mustStatus(t, w, http.StatusOK)
	}
	w = e.admin(http.MethodPut, "/api/v1/applications/parameters", map[string]any{
		"application": "payments-api", "key": "rate-limit", "value": "100",
		"content_type": "integer", "metadata_json": "{}", "environments": []string{"dev", "prod-gcp"},
	})
	mustStatus(t, w, http.StatusOK)
	results, ok := decodeBody(t, w)["results"].([]any)
	if !ok || len(results) != 2 {
		t.Fatalf("bulk results = %s", w.Body.String())
	}
	w = e.admin(http.MethodGet, "/api/v1/applications/dashboard?name=payments-api", nil)
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	rows, ok := body["rows"].([]any)
	if !ok || len(rows) != 1 {
		t.Fatalf("dashboard = %s", w.Body.String())
	}
	row := rows[0].(map[string]any)
	cells := row["environments"].(map[string]any)
	if cells["dev"].(map[string]any)["value"] != "100" || cells["prod-gcp"].(map[string]any)["value"] != "100" {
		t.Fatalf("dashboard cells = %s", w.Body.String())
	}

	// Value-only matrix edits preserve each target's own metadata in storage.
	for _, env := range []string{"dev", "prod-gcp"} {
		w = e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
			"env": env, "app": "payments-api", "key": "rate-limit", "value": "101",
			"content_type": "integer", "metadata_json": `{"owner":"` + env + `"}`,
		})
		mustStatus(t, w, http.StatusOK)
	}
	w = e.admin(http.MethodPut, "/api/v1/applications/parameters", map[string]any{
		"application": "payments-api", "key": "rate-limit", "value": "102",
		"content_type": "integer", "metadata_json": "{}", "preserve_metadata": true,
		"environments": []string{"dev", "prod-gcp"},
	})
	mustStatus(t, w, http.StatusOK)
	for _, env := range []string{"dev", "prod-gcp"} {
		w = e.admin(http.MethodGet, "/api/v1/parameters/metadata?env="+env+"&app=payments-api&key=rate-limit", nil)
		mustStatus(t, w, http.StatusOK)
		if got := decodeBody(t, w)["metadata_json"]; got != `{"owner":"`+env+`"}` {
			t.Fatalf("%s metadata = %v", env, got)
		}
	}
}

func TestMethodNotAllowed(t *testing.T) {
	e := newTestEnv(t)
	// POST is not registered on /parameters (PUT is).
	w := e.admin(http.MethodPost, "/api/v1/parameters", nil)
	mustStatus(t, w, http.StatusMethodNotAllowed)
}

func TestHealthReportsListenerDetails(t *testing.T) {
	e := newTestEnv(t)
	body := decodeBody(t, e.do(http.MethodGet, "/api/v1/health", nil, nil))
	if body["grpc_addr"] != "" || body["tls_enabled"] != false {
		t.Fatalf("default health listener fields = %v", body)
	}
	if body["admin_client_cert_required"] != false || body["client_cert_presented"] != false {
		t.Fatalf("default health admin-cert fields = %v", body)
	}

	srv, err := New(e.svc, Config{Addr: ":0", Version: "test-version", GRPCAddr: "0.0.0.0:8443", TLSEnabled: true, AdminClientCertRequired: true})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	mustStatus(t, w, http.StatusOK)
	body = decodeBody(t, w)
	if body["grpc_addr"] != "0.0.0.0:8443" || body["tls_enabled"] != true {
		t.Fatalf("configured health listener fields = %v", body)
	}
	// The console reads these two to explain an admin sign-in that cannot
	// succeed on this connection.
	if body["admin_client_cert_required"] != true || body["client_cert_presented"] != false {
		t.Fatalf("configured health admin-cert fields = %v", body)
	}

	// A request that actually arrived over TLS reports tls_enabled regardless of config.
	r := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	r.TLS = &tls.ConnectionState{}
	w = httptest.NewRecorder()
	e.handler.ServeHTTP(w, r)
	if body := decodeBody(t, w); body["tls_enabled"] != true || body["client_cert_presented"] != false {
		t.Fatalf("tls request health = %v", body)
	}
}

func TestRollbackReleaseHTTP(t *testing.T) {
	e := newReleaseTestEnv(t)
	e.createNS("prod", "app")
	create := func(value string) {
		w := e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{"env": "prod", "app": "app", "key": "config", "value": value, "content_type": "integer"})
		mustStatus(t, w, http.StatusOK)
		w = e.admin(http.MethodPost, "/api/v1/releases", map[string]any{
			"namespace": map[string]any{"env": "prod", "app": "app"}, "name": "runtime",
			"schema_version": 0,
			"entries":        []map[string]any{{"alias": "config", "kind": "parameter", "ref": map[string]any{"namespace": map[string]any{"env": "prod", "app": "app"}, "key": "config"}}},
		})
		mustStatus(t, w, http.StatusCreated)
	}
	activate := func(version int) {
		w := e.admin(http.MethodPost, "/api/v1/releases/activate", map[string]any{"namespace": map[string]any{"env": "prod", "app": "app"}, "name": "runtime", "version": version, "schema_version": 0})
		mustStatus(t, w, http.StatusOK)
	}
	w := e.admin(http.MethodPost, "/api/v1/releases/rollback", map[string]any{"env": "prod", "app": "app", "name": "runtime", "schema_version": 0})
	mustStatus(t, w, http.StatusPreconditionFailed)
	create("1")
	create("2")
	activate(1)
	w = e.admin(http.MethodPost, "/api/v1/releases/rollback", map[string]any{"env": "prod", "app": "app", "name": "runtime", "schema_version": 0})
	mustStatus(t, w, http.StatusPreconditionFailed)
	activate(2)
	w = e.admin(http.MethodPost, "/api/v1/releases/rollback", map[string]any{"env": "prod", "app": "app", "name": "runtime", "schema_version": 0, "expected_current_version": 1})
	mustStatus(t, w, http.StatusConflict)
	if errCode(t, w) != "aborted" {
		t.Fatalf("code = %s", errCode(t, w))
	}
	w = e.admin(http.MethodPost, "/api/v1/releases/rollback", map[string]any{"env": "prod", "app": "app", "name": "runtime", "schema_version": 0, "expected_current_version": 2})
	mustStatus(t, w, http.StatusOK)
	body := decodeBody(t, w)
	if body["rolled_back_from"].(float64) != 2 || body["changed"] != true || body["previous_version"].(float64) != 2 || body["release"].(map[string]any)["version"].(float64) != 1 {
		t.Fatalf("rollback body = %v", body)
	}
	w = e.do(http.MethodPost, "/api/v1/releases/rollback", map[string]any{"env": "prod", "app": "app", "name": "runtime"}, nil)
	mustStatus(t, w, http.StatusUnauthorized)
}

func TestCreateReleaseRequiresSchemaVersionPresence(t *testing.T) {
	e := newReleaseTestEnv(t)
	e.createNS("prod", "app")
	w := e.admin(http.MethodPut, "/api/v1/parameters", map[string]any{
		"env": "prod", "app": "app", "key": "config", "value": "1", "content_type": "integer",
	})
	mustStatus(t, w, http.StatusOK)

	request := map[string]any{
		"namespace": map[string]any{"env": "prod", "app": "app"},
		"name":      "runtime",
		"entries": []map[string]any{{
			"alias": "config", "kind": "parameter",
			"ref":   map[string]any{"namespace": map[string]any{"env": "prod", "app": "app"}, "key": "config"},
			"label": "current",
		}},
	}
	for _, value := range []any{"missing", nil} {
		if value == nil {
			request["schema_version"] = nil
		} else {
			delete(request, "schema_version")
		}
		w = e.admin(http.MethodPost, "/api/v1/releases", request)
		mustStatus(t, w, http.StatusBadRequest)
		if errCode(t, w) != "invalid_argument" {
			t.Fatalf("schema selector %v code = %s", value, errCode(t, w))
		}
	}

	request["schema_version"] = 0
	w = e.admin(http.MethodPost, "/api/v1/releases", request)
	mustStatus(t, w, http.StatusCreated)
	release := decodeBody(t, w)["release"].(map[string]any)
	if release["schema_version"].(float64) != 0 || release["version"].(float64) != 1 {
		t.Fatalf("explicit schema zero release = %v, want schema 0 version 1", release)
	}
}
