package cli

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
)

type externalAdminStub struct {
	kmsv1.UnimplementedAdminServiceServer
	wantEnabled bool
}

func (s *externalAdminStub) CreateIdentity(_ context.Context, req *kmsv1.CreateIdentityRequest) (*kmsv1.CreateIdentityResponse, error) {
	if req.GetName() != "svc" || req.GetKind() != "client" || req.GetCertTtlSeconds() != 0 ||
		len(req.AuthMethods) != 1 || req.AuthMethods[0] != "external-mtls" {
		return nil, fmt.Errorf("wrong create request: %v", req)
	}
	return &kmsv1.CreateIdentityResponse{Identity: &kmsv1.Identity{
		Name: req.Name, Kind: req.Kind, Namespace: req.Namespace, ExternalMtls: true,
	}}, nil
}

func (s *externalAdminStub) SetIdentityExternalMTLS(_ context.Context, req *kmsv1.SetIdentityExternalMTLSRequest) (*kmsv1.SetIdentityExternalMTLSResponse, error) {
	if req.GetName() != "svc" || req.Enabled == nil || req.GetEnabled() != s.wantEnabled {
		return nil, fmt.Errorf("wrong opt-in request: %v", req)
	}
	return &kmsv1.SetIdentityExternalMTLSResponse{}, nil
}

func (s *externalAdminStub) GetExternalMTLSStatus(context.Context, *kmsv1.GetExternalMTLSStatusRequest) (*kmsv1.GetExternalMTLSStatusResponse, error) {
	return &kmsv1.GetExternalMTLSStatusResponse{
		Revision: "abc", Error: "one disabled anchor",
		LastReloadError: "invalid replacement bundle",
		Anchors: []*kmsv1.ExternalMTLSAnchorStatus{
			{Name: "bad", Error: "invalid PEM"},
			{Name: "cluster-prod", Mappings: []*kmsv1.ExternalMTLSMappingStatus{{
				Uri: "spiffe://example.org/ns/prod/sa/api", Identity: "svc", LastSerial: "2f", LastSuccessUnixMs: 1735689600000,
			}}},
		},
	}, nil
}

func TestAdminExternalMTLSRegistration(t *testing.T) {
	args := []string{"-o", "json", "admin", "identity", "create", "svc", "--auth", "external-mtls", "--insecure"}
	c, code := runAdminJSON(t, &externalAdminStub{}, args...)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, c.stderr())
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(c.stdout()), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["name"] != "svc" || doc["token"] != nil || doc["cert"] != nil || !strings.Contains(c.stderr(), "whoami") {
		t.Fatal("expected the identity, no credentials and verification guidance")
	}
	for _, extra := range [][]string{{"--ttl", "1h"}, {"--out", t.TempDir()}, {"--kind", "admin"}} {
		test, result := runAdminJSON(t, &externalAdminStub{}, append(args, extra...)...)
		if result != exitUsage || test.stdout() != "" {
			t.Fatalf("incompatible flags %v: exit=%d, stdout=%q", extra, result, test.stdout())
		}
	}
}

func TestAdminExternalMTLSEligibility(t *testing.T) {
	for _, action := range []string{"enable", "disable"} {
		enabled := action == "enable"
		c, code := runAdminJSON(t, &externalAdminStub{wantEnabled: enabled},
			"admin", "identity", "external-mtls", "svc", action, "--insecure", "-o", "json")
		if code != 0 {
			t.Fatalf("%s: exit=%d, stderr=%s", action, code, c.stderr())
		}
		assertJSONDocument(t, c, fmt.Sprintf("{\n  \"name\": \"svc\",\n  \"external_mtls\": %t\n}\n", enabled))
	}
}

func TestAdminExternalMTLSStatus(t *testing.T) {
	args := []string{"admin", "external-mtls", "status", "--insecure"}
	c, code := runAdminJSON(t, &externalAdminStub{}, args...)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, c.stderr())
	}
	for _, want := range []string{"abc", "cluster-prod", "spiffe://example.org/ns/prod/sa/api", "svc", "2025-01-01T00:00:00Z", "2f", "invalid PEM", "Automatic reload rejected", "invalid replacement bundle"} {
		if !strings.Contains(c.stdout(), want) {
			t.Fatalf("missing %q in %s", want, c.stdout())
		}
	}
	c, code = runAdminJSON(t, &externalAdminStub{}, append(args, "-o", "json")...)
	var doc externalMTLSStatusJSON
	if code != 0 || json.Unmarshal([]byte(c.stdout()), &doc) != nil || len(doc.Anchors) != 2 ||
		doc.LastReloadError != "invalid replacement bundle" || doc.Error != "one disabled anchor" ||
		doc.Anchors[0].Error == "" || len(doc.Anchors[1].Mappings) != 1 || doc.Anchors[1].Mappings[0].LastSerial != "2f" {
		t.Fatalf("JSON status exit=%d stdout=%s stderr=%s", code, c.stdout(), c.stderr())
	}
}
