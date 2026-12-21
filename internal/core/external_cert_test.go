package core

import (
	"errors"
	"testing"

	"github.com/Suhaibinator/kms/internal/domain"
)

func TestExternalDelegatedCertificateIssuance(t *testing.T) {
	ctx := t.Context()
	s, store, in, _ := externalFixture(t)
	withCA(t, s)
	admin := adminPrincipal()
	if _, err := s.CreateIdentity(ctx, admin, CreateIdentityInput{
		Name: "app", Kind: domain.IdentityKindClient, Namespace: &tns,
		AuthMethods: []domain.AuthMethod{"external-mtls"},
	}); err != nil {
		t.Fatal(err)
	}
	workload, err := s.ResolvePrincipal(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	local := boundClientPrincipal("issuer", tns)
	local.Method = domain.AuthMethodMTLS
	bindIdentity(store, "issuer", domain.IdentityKindClient, &tns)
	for _, name := range []string{"app", "issuer"} {
		store.addPolicy(domain.Policy{Name: "cert-" + name, Subject: name, Allow: []domain.PolicyRule{
			{Operation: domain.OpAdminIdentityCert, Env: tns.Env, App: tns.App},
		}})
	}

	for _, tc := range []struct {
		caller Principal
		target string
		reason string
	}{
		{workload, "app", "external_caller"},
		{workload, "issuer", "external_caller"},
		{workload, "missing", "external_caller"},
		{local, "app", "external_target"},
	} {
		bundle, err := s.IssueIdentityCertificate(ctx, tc.caller, tc.target, 0)
		if !errors.Is(err, domain.ErrPermissionDenied) || bundle != nil || len(store.certsBySerial) != 0 {
			t.Fatalf("%s issuing for %s: expected denial before issuance, got %v", tc.caller.Identity.Name, tc.target, err)
		}
		ev := requireLastAudit(t, store, "identity.cert.issue", "deny")
		assertMetadata(t, ev, tc.reason, domain.OpAdminIdentityCert)
	}

	bundle, err := s.IssueIdentityCertificate(ctx, admin, "app", 0)
	if err != nil {
		t.Fatalf("admin adding a built-in credential: %v", err)
	}
	if err := s.RevokeIdentityCertificate(ctx, local, "app", bundle.Serial); err != nil {
		t.Fatalf("delegated revocation: %v", err)
	}
	if err := s.SetIdentityExternalMTLS(ctx, admin, "app", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueIdentityCertificate(ctx, local, "app", 0); err != nil {
		t.Fatalf("delegated issuance after opt-out: %v", err)
	}
}
