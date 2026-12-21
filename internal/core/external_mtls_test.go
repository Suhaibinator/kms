package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Suhaibinator/kms/internal/ca"
	"github.com/Suhaibinator/kms/internal/crypto"
	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/externalmtls"
)

const workloadURI = "spiffe://example.org/ns/billing/sa/api"

// Build an ordinary client chain independently from the service's built-in CA.
func externalFixture(t *testing.T) (*Service, *fakeStore, CredentialInput, func(string, string) *externalmtls.Snapshot) {
	t.Helper()
	authority, cert, key, err := ca.Generate()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(key)
	signer, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(workloadURI)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(42), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{uri},
	}, authority.Certificate(), pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: authority.CertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), cert, 0600); err != nil {
		t.Fatal(err)
	}
	load := func(name, extra string) *externalmtls.Snapshot {
		t.Helper()
		path := filepath.Join(dir, "workload.yaml")
		data := fmt.Sprintf("anchors:\n- name: cluster\n  roots_file: ca.pem\n  mappings:\n  - uri: %s\n    identity: %s\n%s", workloadURI, name, extra)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		snapshot := externalmtls.Load(path, nil)
		if err := snapshot.Err(); err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	store := newFakeStore()
	store.addNamespace(tns, domain.AuthMethodMTLS)
	s := newTestService(store)
	s.SetExternalMTLS(load("app", ""))
	in := CredentialInput{
		External: s.ExternalMTLS(), VerifiedChains: chains, ExternalBinding: new(ExternalBinding),
		PeerCert: leaf, RemoteAddr: "192.0.2.1", UserAgent: "test", RequestID: "auth-test",
	}
	return s, store, in, load
}

func TestExternalRegistration(t *testing.T) {
	ctx := context.Background()
	store := newFakeStore()
	s := newTestService(store)
	s.SetAuditEnabled(false)
	m := newRecordingMetrics()
	s.SetMetrics(m)
	admin := adminPrincipal()
	client := clientPrincipal("delegated")
	in := CreateIdentityInput{Name: "app", Kind: domain.IdentityKindClient, AuthMethods: []domain.AuthMethod{"external-mtls"}}
	if _, err := s.CreateIdentity(ctx, client, in); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("client create = %v", err)
	}
	for _, invalid := range []CreateIdentityInput{
		{Name: "app", Kind: domain.IdentityKindAdmin, AuthMethods: in.AuthMethods},
		{Name: "app", Kind: in.Kind, AuthMethods: []domain.AuthMethod{"external-mtls", "token"}},
		{Name: "app", Kind: in.Kind, AuthMethods: []domain.AuthMethod{"mtls", "external-mtls"}},
		{Name: "app", Kind: in.Kind, AuthMethods: in.AuthMethods, CertTTL: time.Hour},
	} {
		if _, err := s.CreateIdentity(ctx, admin, invalid); !errors.Is(err, domain.ErrInvalidArgument) {
			t.Errorf("create %+v = %v", invalid, err)
		}
	}
	store.auditErr = errors.New("no audit")
	if _, err := s.CreateIdentity(ctx, admin, in); !errors.Is(err, domain.ErrFailedPrecondition) {
		t.Fatalf("unaudited registration = %v", err)
	}
	store.auditErr = nil
	res, err := s.CreateIdentity(ctx, admin, in)
	if err != nil || !res.Identity.ExternalMTLS || res.Cert != nil || res.Token != "" || res.Identity.HasToken || len(res.Identity.Certs) != 0 {
		t.Fatalf("unexpected registration: %+v err %v", res, err)
	}
	assertMetadata(t, requireLastAudit(t, store, "identity.write", "allow"), `"external_mtls":"true"`, `"action":"create"`)
	if err := s.SetIdentityExternalMTLS(ctx, client, "app", false); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("client mutation = %v", err)
	}
	store.addIdentity("root", domain.IdentityKindAdmin, "")
	if err := s.SetIdentityExternalMTLS(ctx, admin, "root", true); !errors.Is(err, domain.ErrInvalidArgument) {
		t.Fatalf("admin opt-in = %v", err)
	}
	store.auditErr = errors.New("audit down")
	if err := s.SetIdentityExternalMTLS(ctx, admin, "app", false); !errors.Is(err, domain.ErrFailedPrecondition) {
		t.Fatalf("unaudited change = %v", err)
	}
	store.auditErr = nil
	if err := s.SetIdentityExternalMTLS(ctx, admin, "app", false); err != nil {
		t.Fatal(err)
	}
	assertMetadata(t, requireLastAudit(t, store, "identity.write", "allow"), `"external_mtls":"false"`)
	expectCount(t, m, "audit:identity.write:allow", 2)
	expectCount(t, m, "audit_write_failed", 2)
}

func TestExternalRequestAndStream(t *testing.T) {
	ctx := context.Background()
	s, store, in, load := externalFixture(t)
	s.SetAuditEnabled(false)
	for _, name := range []string{"app", "other"} {
		_, err := s.CreateIdentity(ctx, adminPrincipal(), CreateIdentityInput{
			Name: name, Namespace: &tns, Kind: domain.IdentityKindClient, AuthMethods: []domain.AuthMethod{"external-mtls"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.ExternalMTLSStatus(ctx, clientPrincipal("app")); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("non-admin status = %v", err)
	}
	// The first RPC is delayed until after the mapping change.
	next := load("other", "")
	s.SetExternalMTLS(next)
	pr, err := s.ResolvePrincipal(ctx, in)
	if err != nil || pr.Method != domain.AuthMethodMTLS || pr.Identity.Name != "app" || pr.Serial != "2a" || pr.Fingerprint != CertFingerprint(in.PeerCert) {
		t.Fatalf("old connection: %+v %v", pr, err)
	}
	ev := requireLastAudit(t, store, "auth.success", "allow")
	assertMetadata(t, ev, workloadURI, "cluster", "app", "2a", pr.Fingerprint, in.External.Status().Revision)
	if ev.ActorIdentity != "app" || ev.RequestID != in.RequestID {
		t.Fatalf("unexpected audit attribution: %+v", ev)
	}
	if err := s.ReauthorizeWatch(ctx, pr, tns); err != nil {
		t.Fatalf("home grant on existing stream: %v", err)
	}
	current := in
	current.External, current.ExternalBinding = next, new(ExternalBinding)
	second, err := s.ResolvePrincipal(ctx, current)
	if err != nil || second.Identity.Name != "other" {
		t.Fatalf("new connection: %+v %v", second, err)
	}
	status, err := s.ExternalMTLSStatus(ctx, adminPrincipal())
	if err != nil {
		t.Fatal(err)
	}
	if m := status.Anchors[0].Mappings[0]; m.LastSerial != "2a" || m.LastSuccessUnixMS == 0 {
		t.Fatalf("missing observation: %+v", m)
	}
	ns := store.namespaces[tns.String()]
	ns.AllowedAuthMethods = []domain.AuthMethod{domain.AuthMethodToken}
	store.namespaces[tns.String()] = ns
	if err := s.ReauthorizeWatch(ctx, pr, tns); !errors.Is(err, domain.ErrPermissionDenied) {
		t.Fatalf("method change = %v", err)
	}
	s.SetExternalMTLS(load("other", "  deny:\n    uris: ["+workloadURI+"]\n"))
	for _, stream := range []Principal{pr, second} {
		if err := s.ReauthorizeWatch(ctx, stream); !errors.Is(err, domain.ErrUnauthenticated) {
			t.Fatalf("denied stream = %v", err)
		}
		assertMetadata(t, requireLastAudit(t, store, "auth.failure", "deny"), "denied", workloadURI)
	}
	if _, err := s.ResolvePrincipal(ctx, in); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("old connection after denial = %v", err)
	}
}

func TestExternalRefusals(t *testing.T) {
	ctx := context.Background()
	s, store, in, _ := externalFixture(t)
	store.addIdentity("other", domain.IdentityKindClient, "kms_other")
	s.SetAdminRequireClientCert(false)
	deny := func(reason string) {
		t.Helper()
		before := len(store.audits)
		if _, err := s.ResolvePrincipal(ctx, in); !errors.Is(err, domain.ErrUnauthenticated) {
			t.Fatalf("%s: got %v", reason, err)
		}
		if len(store.audits) != before+1 {
			t.Fatalf("%s: expected one outcome for credential pair", reason)
		}
		ev := requireLastAudit(t, store, "auth.failure", "deny")
		assertMetadata(t, ev, reason)
		if ev.ActorIdentity != "" || (in.Token != "" && strings.Contains(ev.Metadata, in.Token)) {
			t.Fatalf("unexpected attribution: %+v", ev)
		}
	}
	in.Token = "kms_other"
	chains := in.VerifiedChains
	in.VerifiedChains = nil
	deny("unverified_chain")
	in.VerifiedChains = chains
	deny("identity_missing")
	store.addIdentity("app", domain.IdentityKindAdmin, "kms_admin")
	in.Token = "kms_admin"
	deny("identity_ineligible")
	store.addIdentity("app", domain.IdentityKindClient, "kms_app")
	deny("identity_ineligible")
	if err := s.SetIdentityExternalMTLS(ctx, adminPrincipal(), "app", true); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"kms_other", "kms_nope"} {
		in.Token = token
		deny("credential_mismatch")
	}
	in.Token = "kms_app"
	pr, err := s.ResolvePrincipal(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	delete(store.identitiesByHash, string(crypto.TokenHash(in.Token)))
	if err := s.ReauthorizeWatch(ctx, pr); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("token withdrawn: %v", err)
	}
	in.Token = ""
	if err := s.SetIdentityExternalMTLS(ctx, adminPrincipal(), "app", false); err != nil {
		t.Fatal(err)
	}
	deny("identity_ineligible")
	if err := s.SetIdentityExternalMTLS(ctx, adminPrincipal(), "app", true); err != nil {
		t.Fatal(err)
	}
	id := store.identitiesByName["app"]
	id.Disabled = true
	store.identitiesByName["app"] = id
	deny("identity_disabled")
	id.Disabled = false
	id.ID++
	store.identitiesByName["app"] = id
	deny("identity_changed")
	id.ID--
	store.identitiesByName["app"] = id
	s.now = func() time.Time { return in.PeerCert.NotAfter }
	deny("expired")
}

func TestExternalMandatoryAudit(t *testing.T) {
	ctx := context.Background()
	s, store, in, _ := externalFixture(t)
	s.SetAuditEnabled(false)
	m := newRecordingMetrics()
	s.SetMetrics(m)
	store.addIdentity("app", domain.IdentityKindClient, "")
	if err := s.SetIdentityExternalMTLS(ctx, adminPrincipal(), "app", true); err != nil {
		t.Fatal(err)
	}
	s.AuditTLSFailure(ctx, "peer", errors.New("eof"))
	expectCount(t, m, "auth_failure:mtls", 0)
	s.AuditTLSFailure(ctx, "peer", &tls.CertificateVerificationError{
		UnverifiedCertificates: []*x509.Certificate{in.PeerCert},
		Err:                    x509.UnknownAuthorityError{Cert: in.PeerCert},
	})
	ev := requireLastAudit(t, store, "auth.failure", "deny")
	assertMetadata(t, ev, `"verified":"false"`, `"anchor":""`, `"identity":""`, CertFingerprint(in.PeerCert), workloadURI, "untrusted_ca")
	if ev.ActorIdentity != "" || ev.ActorType != "unknown" || ev.RequestID == "" {
		t.Fatalf("TLS failure: %+v", ev)
	}
	if err := s.AuditExternalMTLSReload(ctx, in.External.Status(), "sighup"); err != nil {
		t.Fatal(err)
	}
	assertMetadata(t, requireLastAudit(t, store, "external_mtls.reload", "allow"), in.External.Status().Revision)
	store.auditErr = errors.New("audit offline")
	for range 2 {
		if _, err := s.ResolvePrincipal(ctx, in); !errors.Is(err, domain.ErrUnauthenticated) || strings.Contains(err.Error(), "audit") {
			t.Fatalf("unaudited success should be a generic refusal: %v", err)
		}
		if in.ExternalBinding.identityID.Load() != 0 {
			t.Fatal("failed audit published an identity")
		}
	}
	if err := s.AuditExternalMTLSReload(ctx, in.External.Status(), "sighup"); !errors.Is(err, domain.ErrFailedPrecondition) {
		t.Fatalf("unaudited reload: %v", err)
	}
	expectCount(t, m, "audit_write_failed", 3)
	store.auditErr = nil
	if _, err := s.ResolvePrincipal(ctx, in); err != nil {
		t.Fatalf("retry after recovery: %v", err)
	}
	store.auditErr = errors.New("audit offline")
	if _, err := s.ResolvePrincipal(ctx, in); err != nil {
		t.Fatalf("already audited connection: %v", err)
	}
	in.ExternalBinding = new(ExternalBinding)
	if _, err := s.ResolvePrincipal(ctx, in); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("new connection needs its own audit: %v", err)
	}
	expectCount(t, m, "audit:auth.success:allow", 1)
	expectCount(t, m, "audit_write_failed", 4)
}

func TestExternalConcurrentFirstRequests(t *testing.T) {
	ctx := context.Background()
	s, store, in, _ := externalFixture(t)
	m := newRecordingMetrics()
	s.SetMetrics(m)
	id := store.addIdentity("app", domain.IdentityKindClient, "")
	if err := s.SetIdentityExternalMTLS(ctx, adminPrincipal(), "app", true); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			s.SetExternalMTLS(in.External)
			if _, err := s.ResolvePrincipal(ctx, in); err != nil {
				t.Error(err)
			}
			if _, err := s.ExternalMTLSStatus(ctx, adminPrincipal()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	expectCount(t, m, "audit:auth.success:allow", 1)
	if got := in.ExternalBinding.identityID.Load(); got != id.ID {
		t.Fatalf("pinned identity = %v", got)
	}
}

func TestExternalRefusalAuditBudgets(t *testing.T) {
	s, store, in, _ := externalFixture(t)
	s.SetAuditEnabled(false)
	m := newRecordingMetrics()
	s.SetMetrics(m)
	now := time.Now()
	s.external.refusalsByIP.SetNow(func() time.Time { return now })
	s.external.refusalsTotal.SetNow(func() time.Time { return now })
	fail := &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{in.PeerCert}, Err: x509.UnknownAuthorityError{Cert: in.PeerCert}}
	for i := range 20 {
		s.AuditTLSFailure(t.Context(), fmt.Sprintf("192.0.2.1:%d", 3000+i), fail)
	}
	s.SetExternalMTLS(in.External)
	// Raw HTTP IPs, gRPC host:port and mapped IPv4 share one bucket.
	for _, remote := range []string{"192.0.2.1", "[::ffff:192.0.2.1]:443"} {
		in.RemoteAddr = remote
		if _, err := s.ResolvePrincipal(t.Context(), in); !errors.Is(err, domain.ErrUnauthenticated) {
			t.Fatalf("suppressed audit changed admission: %v", err)
		}
	}
	expectCount(t, m, "audit:auth.failure:deny", 20)
	for i := range 21 {
		s.AuditTLSFailure(t.Context(), fmt.Sprintf("[2001:db8::%x]:8443", i+1), fail)
	}
	expectCount(t, m, "audit:auth.failure:deny", 40)
	expectCount(t, m, "rate_limited:"+LimiterExternalRefusalAudit, 3)
	expectCount(t, m, "auth_failure:mtls", 43)

	// The refusal budget cannot block success audits.
	store.addIdentity("app", domain.IdentityKindClient, "")
	if err := s.SetIdentityExternalMTLS(t.Context(), adminPrincipal(), "app", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolvePrincipal(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	expectCount(t, m, "audit:auth.success:allow", 1)
	now = now.Add(6 * time.Second)
	s.AuditTLSFailure(t.Context(), "192.0.2.1:9000", fail)
	expectCount(t, m, "audit:auth.failure:deny", 41)
}
