//go:build darwin || linux

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/domain"
)

const billingURI = "spiffe://example.org/ns/billing/sa/api"

// Both issuers attest the same URI. Only the verified path may select the
// profile. A valid dev certificate must never pick up the production rule.
const workloadTrust = `anchors:
  - name: cluster-prod
    roots_file: prod.pem
    max_lifetime: 2h
    mappings:
      - {uri: "spiffe://example.org/ns/billing/sa/api", identity: %s}
      - {uri: "spiffe://example.org/ns/billing/sa/admin", identity: ops}
      - {uri: "spiffe://example.org/ns/billing/sa/missing", identity: missing}
    %s
  - name: cluster-dev
    roots_file: dev.pem
    mappings:
      - {uri: "spiffe://example.org/ns/billing/sa/api", identity: reader}
`

// Exercise the actual serve entry point and SIGHUP path. Use a subprocess so
// signal delivery cannot affect other tests or the integration test runner.
func TestExternalMTLSWorkloadLifecycle(t *testing.T) {
	binary := buildParameterStoreBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	h := newHarness(t)
	h.ensureNSRef(nsRef("prod", "billing"), domain.AuthMethodMTLS)
	h.ensureNSRef(nsRef("prod", "token"), domain.AuthMethodToken)
	mustPutParam(t, h, "/prod/billing/mode", "verified")
	mustPutParam(t, h, "/prod/token/mode", "hidden")
	_, readerToken := h.createClient("reader")
	adminCert, root, write := prepareWorkloadServer(t, ctx, h)
	prod, dev := workloadCA(t, "prod"), workloadCA(t, "dev")
	write("prod.pem", prod.pem())
	write("dev.pem", dev.pem())
	write("trust.yaml", fmt.Sprintf(workloadTrust, "billing-api", ""))
	process, dial := serveWorkloads(t, h, binary, write)
	admin := kmsv1.NewAdminServiceClient(dial(adminCert))
	trust := func() *kmsv1.GetExternalMTLSStatusResponse {
		t.Helper()
		res, err := admin.GetExternalMTLSStatus(root, &kmsv1.GetExternalMTLSStatusRequest{}, grpc.WaitForReady(true))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	initial := trust()
	if initial.GetRevision() == "" || initial.GetError() != "" || len(initial.GetAnchors()) != 2 {
		t.Fatalf("initial trust: %v", initial)
	}
	reload := func(target, deny string) *kmsv1.GetExternalMTLSStatusResponse {
		t.Helper()
		before := trust().GetRevision()
		write("trust.yaml", fmt.Sprintf(workloadTrust, target, deny))
		if err := process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		for {
			if active := trust(); active.GetRevision() != before {
				return active
			}
			select {
			case <-ctx.Done():
				t.Fatal("timed out waiting for trust reload")
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	created, err := admin.CreateIdentity(root, &kmsv1.CreateIdentityRequest{
		Name: "billing-api", Kind: domain.IdentityKindClient, Namespace: networkNS("prod", "billing"),
		AuthMethods: []string{"external-mtls"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !created.GetIdentity().GetExternalMtls() || created.GetCert() != nil || created.GetToken() != "" ||
		created.GetIdentity().GetHasToken() || len(created.GetIdentity().GetCerts()) != 0 {
		t.Fatal("external registration did not opt in without issuing credentials")
	}
	check := func(ctx context.Context, conn *grpc.ClientConn, want string) {
		t.Helper()
		got, err := kmsv1.NewAdminServiceClient(conn).WhoAmI(ctx, &kmsv1.WhoAmIRequest{})
		if want == "" {
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("WhoAmI = %v, %v, want Unauthenticated", got, err)
			}
			return
		}
		if err != nil || got.GetName() != want || got.GetAuthMethod() != "mtls" || got.GetKind() != domain.IdentityKindClient {
			t.Fatalf("WhoAmI = %v, %v, want %s via mTLS", got, err, want)
		}
	}
	leaf := prod.client(t, 10, billingURI)
	first := dial(leaf)
	check(ctx, first, "billing-api")
	// Expiry is rejected by the TLS stack before any gRPC interceptor runs.
	expired := prod.issue(t, 9, billingURI, time.Now().Add(-time.Minute))
	expiredConn := dial(expired)
	if _, err := kmsv1.NewAdminServiceClient(expiredConn).WhoAmI(ctx, &kmsv1.WhoAmIRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("expected TLS refusal for expired certificate, got %v", err)
	}
	_ = expiredConn.Close()
	check(root, first, "") // A valid external certificate cannot stand in for the admin certificate.
	check(networkAuthContext(ctx, readerToken), first, "")
	check(networkAuthContext(ctx, "invalid"), first, "")
	check(root, dial(prod.client(t, 11, "kms://identity/ops")), "")
	check(ctx, dial(prod.client(t, 12, "spiffe://example.org/ns/billing/sa/admin")), "")
	check(ctx, dial(prod.client(t, 13, "spiffe://example.org/ns/billing/sa/missing")), "")
	check(networkAuthContext(ctx, readerToken), dial(prod.client(t, 14, "spiffe://example.org/ns/billing/sa/unmapped")), "")
	checkWorkloadPolicy(t, ctx, first, root, admin)

	other := dial(dev.client(t, 10, billingURI))
	check(ctx, other, "") // Existing clients start opted out.
	if _, err := admin.SetIdentityExternalMTLS(root, &kmsv1.SetIdentityExternalMTLSRequest{Name: "reader", Enabled: new(true)}); err != nil {
		t.Fatal(err)
	}
	other = dial(dev.client(t, 11, billingURI))
	check(networkAuthContext(ctx, readerToken), other, "reader")

	// Even a connection whose only RPC so far is a public health check must
	// use the mapping selected at its handshake, not the one at first login.
	delayed := dial(leaf)
	if _, err := kmsv1.NewAdminServiceClient(delayed).Health(ctx, &kmsv1.HealthRequest{}); err != nil {
		t.Fatal(err)
	}
	reload("reader", "")
	second := dial(leaf)
	check(ctx, first, "billing-api")
	check(ctx, delayed, "billing-api")
	check(ctx, second, "reader")
	release := watchBillingRelease(t, ctx, first)
	stream := watchBilling(t, ctx, first)
	reload("reader", `deny: {uris: ["`+billingURI+`"]}`)
	check(ctx, first, "")
	check(networkAuthContext(ctx, readerToken), second, "") // No token fallback on denial.
	check(ctx, dial(prod.client(t, 15, billingURI)), "")    // URI denial covers renewal.
	check(ctx, other, "reader")                             // Same URI, separate CA.
	checkWorkloadStreamDenied(t, "parameter watch", stream.Recv)
	checkWorkloadStreamDenied(t, "release watch", release.Recv)

	// Rotate the root by changing the PEM contents in place. The old and new
	// signing keys both work during overlap. Removing the old key is live.
	nextCA := workloadCA(t, "replacement")
	write("prod.pem", prod.pem()+nextCA.pem())
	reload("billing-api", "")
	old := dial(leaf)
	replacement := nextCA.client(t, 16, billingURI)
	renewed := dial(replacement)
	check(ctx, old, "billing-api")
	check(ctx, renewed, "billing-api")
	checkWorkloadObservation(t, trust(), replacement.Leaf)
	write("prod.pem", nextCA.pem())
	reload("billing-api", "")
	check(ctx, old, "")
	check(ctx, renewed, "billing-api")
	write("prod.pem", "not a PEM certificate")
	if broken := reload("billing-api", ""); broken.GetError() == "" {
		t.Fatalf("invalid CA did not report a disabled anchor: %v", broken)
	}
	check(ctx, renewed, "")
	check(ctx, other, "reader")
	write("prod.pem", nextCA.pem())
	reload("billing-api", "")
	repaired := dial(nextCA.client(t, 17, billingURI))
	check(ctx, repaired, "billing-api")
	if _, err := admin.RevokeIdentity(root, &kmsv1.RevokeIdentityRequest{Name: "billing-api"}); err != nil {
		t.Fatal(err)
	}
	check(ctx, repaired, "")

	checkExternalAudit(t, root, admin, leaf.Leaf, expired.Leaf)
}

func checkWorkloadObservation(t *testing.T, trust *kmsv1.GetExternalMTLSStatusResponse, leaf *x509.Certificate) {
	t.Helper()
	for _, anchor := range trust.GetAnchors() {
		for _, mapping := range anchor.GetMappings() {
			if anchor.GetName() == "cluster-prod" && mapping.GetUri() == billingURI &&
				mapping.GetLastSerial() == core.CertSerial(leaf) && mapping.GetLastSuccessUnixMs() > 0 {
				return
			}
		}
	}
	t.Fatalf("missing renewed certificate in status: %v", trust)
}

func checkExternalAudit(t *testing.T, root context.Context, admin kmsv1.AdminServiceClient, valid, expired *x509.Certificate) {
	t.Helper()
	// Required audit survives --audit-enabled=false. Match the actual denial
	// after remapping, not an earlier token mismatch on the same certificate.
	for _, want := range []struct {
		leaf                                     *x509.Certificate
		kind, reason, verified, anchor, identity string
	}{
		{valid, "auth.success", "authenticated", "true", "cluster-prod", "billing-api"},
		{valid, "auth.failure", "denied", "true", "cluster-prod", "reader"},
		{expired, "auth.failure", "outside_validity", "false", "", ""},
	} {
		rows, err := admin.ListAuditEvents(root, &kmsv1.ListAuditEventsRequest{EventType: want.kind, PageSize: 100})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range rows.GetEvents() {
			var md map[string]string
			if err := json.Unmarshal([]byte(row.GetMetadataJson()), &md); err != nil {
				t.Fatal(err)
			}
			if md["fingerprint"] == core.CertFingerprint(want.leaf) && md["serial"] == core.CertSerial(want.leaf) &&
				md["uri"] == billingURI && md["anchor"] == want.anchor && md["identity"] == want.identity &&
				md["reason"] == want.reason && md["verified"] == want.verified && row.GetRequestId() != "" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing required %s for %s (%s)", want.kind, want.identity, want.reason)
		}
	}
}

func checkWorkloadPolicy(t *testing.T, ctx context.Context, first *grpc.ClientConn, root context.Context, admin kmsv1.AdminServiceClient) {
	t.Helper()
	client := kmsv1.NewParameterServiceClient(first)
	ref := networkRef("prod", "billing", "mode")
	got, err := client.GetParameter(ctx, &kmsv1.GetParameterRequest{Ref: ref})
	if err != nil || got.GetParameter().GetValue() != "verified" {
		t.Fatalf("implicit home read = %v, %v", got, err)
	}
	if _, err := client.PutParameter(ctx, &kmsv1.PutParameterRequest{Ref: ref, Value: "changed", ContentType: "string"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("write without grant: %v", err)
	}
	if _, err := admin.CreatePolicy(root, &kmsv1.CreatePolicyRequest{Policy: &kmsv1.Policy{
		Name: "reader-scope", Subject: "billing-api",
		Allow: []*kmsv1.PolicyRule{{Operation: domain.OpParameterRead, Env: "prod", App: "token"}},
		Deny:  []*kmsv1.PolicyRule{{Operation: domain.OpParameterRead, Env: "prod", App: "billing"}},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.GetParameter(ctx, &kmsv1.GetParameterRequest{Ref: networkRef("prod", "token", "mode")}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("token-only namespace with explicit read grant: %v", err)
	}
	if _, err := client.GetParameter(ctx, &kmsv1.GetParameterRequest{Ref: ref}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("explicit denial must override the home grant: %v", err)
	}
	if _, err := admin.DeletePolicy(root, &kmsv1.DeletePolicyRequest{Name: "reader-scope"}); err != nil {
		t.Fatal(err)
	}
	if _, err := kmsv1.NewAdminServiceClient(first).GetExternalMTLSStatus(ctx, &kmsv1.GetExternalMTLSStatusRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("client requesting admin-only status: %v", err)
	}
}

func watchBilling(t *testing.T, ctx context.Context, first *grpc.ClientConn) kmsv1.WatchService_SubscribeClient {
	t.Helper()
	stream, err := kmsv1.NewWatchServiceClient(first).Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&kmsv1.SubscribeRequest{ClientName: "workload", Namespaces: []*kmsv1.NamespaceRef{networkNS("prod", "billing")}}); err != nil {
		t.Fatal(err)
	}
	if initial, err := stream.Recv(); err != nil || initial.GetSnapshot() == nil {
		t.Fatalf("watch registration: %v, %v", initial, err)
	}
	event, err := stream.Recv()
	if err != nil || event.GetHeartbeat() == nil {
		t.Fatalf("watch did not survive its first reauthorization: %v, %v", event, err)
	}
	if err := stream.Send(&kmsv1.SubscribeRequest{AckedRevision: event.GetRevision()}); err != nil {
		t.Fatal(err)
	}
	return stream
}

func watchBillingRelease(t *testing.T, ctx context.Context, conn *grpc.ClientConn) kmsv1.ConfigurationReleaseService_WatchReleaseClient {
	t.Helper()
	client := kmsv1.NewConfigurationReleaseServiceClient(conn)
	s := &kmsv1.ReleaseSessionRef{
		Namespace: networkNS("prod", "billing"), Name: "runtime", SchemaVersion: new(uint64),
		ClientName: "workload", InstanceId: "pod", SessionId: "session",
	}
	if _, err := client.RegisterReleaseSession(ctx, &kmsv1.RegisterReleaseSessionRequest{Session: s}); err != nil {
		t.Fatal(err)
	}
	stream, err := client.WatchRelease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&kmsv1.WatchReleaseRequest{Request: &kmsv1.WatchReleaseRequest_Register{
		Register: &kmsv1.ReleaseWatchRegistration{
			Namespace: s.Namespace, Name: s.Name, SchemaVersion: s.SchemaVersion,
			ClientName: s.ClientName, InstanceId: s.InstanceId, SessionId: s.SessionId,
		},
	}}); err != nil {
		t.Fatal(err)
	}
	if initial, err := stream.Recv(); err != nil || initial.GetTarget() == nil {
		t.Fatalf("release registration: %v, %v", initial, err)
	}
	return stream
}

func checkWorkloadStreamDenied[T any](t *testing.T, name string, recv func() (*T, error)) {
	t.Helper()
	for {
		if _, err := recv(); err != nil {
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("denied %s: %v", name, err)
			}
			return
		}
	}
}

// prepareWorkloadServer finishes provisioning, then releases the harness
// database to the real serve process.
func prepareWorkloadServer(t *testing.T, ctx context.Context, h *harness) (tls.Certificate, context.Context, func(string, string)) {
	t.Helper()
	ops, err := h.svc.CreateIdentity(ctx, h.admin, core.CreateIdentityInput{Name: "ops", Kind: domain.IdentityKindAdmin})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := h.svc.IssueLocalAdminCertificate(ctx, h.admin, "ops", 0)
	if err != nil {
		t.Fatal(err)
	}
	adminCert, err := tls.X509KeyPair([]byte(bundle.CertPEM), []byte(bundle.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	h.closeStore()

	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(h.dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return adminCert, networkAuthContext(ctx, ops.Token), write
}

func serveWorkloads(t *testing.T, h *harness, binary string, write func(string, string), extraArgs ...string) (*os.Process, func(tls.Certificate) *grpc.ClientConn) {
	t.Helper()
	server, pool := newLoopbackServerCertificate(t)
	key, err := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write("server.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[0]})))
	write("server.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "serve", "--grpc-addr", addr, "--http-addr", "127.0.0.1:0",
		"--sqlite-path", h.dbPath, "--kek-file", h.keyPath, "--watch-heartbeat-interval", "250ms",
		"--tls-enabled", "--server-cert-file", "server.crt", "--server-key-file", "server.key",
		"--external-mtls-file", "trust.yaml", "--audit-enabled=false")
	cmd.Args = append(cmd.Args, extraArgs...)
	cmd.Dir, cmd.Env = h.dir, []string{}
	logs := &syncBuffer{}
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			t.Errorf("serve shutdown timed out: %v", <-done)
		}
		if t.Failed() {
			t.Log(logs.String())
		}
	})
	dial := func(cert tls.Certificate) *grpc.ClientConn {
		t.Helper()
		cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	return cmd.Process, dial
}

type workloadIssuer struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func workloadCA(t *testing.T, name string) workloadIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return workloadIssuer{cert, key}
}

func (ca workloadIssuer) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

func (ca workloadIssuer) client(t *testing.T, serial int64, uri string) tls.Certificate {
	t.Helper()
	return ca.issue(t, serial, uri, time.Now().Add(time.Hour))
}

func (ca workloadIssuer) issue(t *testing.T, serial int64, uri string, expiry time.Time) tls.Certificate {
	t.Helper()
	id, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), URIs: []*url.URL{id},
		NotBefore: expiry.Add(-time.Hour), NotAfter: expiry,
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}
}
