//go:build darwin || linux

package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/sdk/go/kmsclient"
)

// A projected volume swaps the target of ..data. The filenames passed to the
// client and the application's watch registration stay unchanged throughout.
func TestExternalMTLSGoSDKRenewal(t *testing.T) {
	binary := buildParameterStoreBinary(t)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	h := newHarness(t)
	ns := nsRef("prod", "billing")
	h.ensureNSRef(ns, domain.AuthMethodMTLS)
	mustPutParam(t, h, "/prod/billing/mode", "verified")
	mustPutParam(t, h, "/prod/billing/phase", "before")
	const identity = "billing-api"
	if _, err := h.svc.CreateIdentity(ctx, h.admin, core.CreateIdentityInput{
		Name: identity, Kind: domain.IdentityKindClient, Namespace: &ns, AuthMethods: []domain.AuthMethod{"external-mtls"},
	}); err != nil {
		t.Fatal(err)
	}
	adminCert, root, write := prepareWorkloadServer(t, ctx, h)
	issuer := workloadCA(t, "prod")
	write("prod.pem", issuer.pem())
	write("dev.pem", workloadCA(t, "dev").pem())
	write("trust.yaml", fmt.Sprintf(workloadTrust, identity, ""))
	_, dial := serveWorkloads(t, h, binary, write)
	conn := dial(adminCert)
	admin := kmsv1.NewAdminServiceClient(conn)
	if _, err := admin.WhoAmI(root, &kmsv1.WhoAmIRequest{}, grpc.WaitForReady(true)); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(h.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	publish := func(pair tls.Certificate) {
		t.Helper()
		generation := ".." + core.CertSerial(pair.Leaf)
		if err := os.Mkdir(filepath.Join(h.dir, generation), 0700); err != nil {
			t.Fatal(err)
		}
		key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(generation, "tls.crt"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})))
		write(filepath.Join(generation, "tls.key"), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
		tmp := filepath.Join(h.dir, "..next")
		if err := os.Symlink(generation, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(h.dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	first := issuer.issue(t, 101, billingURI, time.Now().Add(20*time.Minute))
	second := issuer.client(t, 102, billingURI)
	publish(first)
	client, err := kmsclient.NewClient(kmsclient.Config{
		Endpoint: conn.Target(), ClientName: "renewal-test",
		ReloadingMTLS: &kmsclient.ReloadingMTLSConfig{
			CertFile: filepath.Join(h.dir, "tls.crt"), KeyFile: filepath.Join(h.dir, "tls.key"),
			CAFile: filepath.Join(h.dir, "server.crt"), PollInterval: 100 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	events := make(chan kmsclient.Event, 4)
	stop, err := client.Watch(ctx, func(e kmsclient.Event) {
		if e.Key == "phase" {
			select {
			case events <- e:
			case <-ctx.Done():
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	expectPhase := func(value string) {
		t.Helper()
		select {
		case e := <-events:
			if e.Type != kmsclient.EventPut || e.Namespace != "prod/billing" || e.Value != value {
				t.Fatalf("expected phase %q, got %+v", value, e)
			}
		case <-ctx.Done():
			t.Fatalf("watch did not receive phase %q", value)
		}
	}
	expectPhase("before")
	waitForRenewedWatch(t, root, admin, first.Leaf)

	// Continuously exercise uncached unary reads during the handoff. Stop
	// between calls so a cancellation cannot mask a failed in-flight read.
	ready, finish, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for i := 0; ; i++ {
			if got, err := client.GetParameter(ctx, "mode"); err != nil || got != "verified" {
				t.Errorf("read %d during renewal: got %q, %v", i, got, err)
				return
			}
			if i == 0 {
				close(ready)
			}
			select {
			case <-finish:
				return
			case <-tick.C:
			}
		}
	}()
	defer func() { close(finish); <-done }()
	select {
	case <-done:
		return // first read failed
	case <-ready:
	}
	publish(second)
	waitForRenewedWatch(t, root, admin, second.Leaf)
	if _, err := kmsv1.NewParameterServiceClient(conn).PutParameter(root, &kmsv1.PutParameterRequest{
		Ref: networkRef("prod", "billing", "phase"), Value: "after", ContentType: "string",
	}); err != nil {
		t.Fatal(err)
	}
	expectPhase("after")
	if got, err := client.GetParameter(ctx, "phase"); err != nil || got != "after" {
		t.Fatalf("read after renewal: got %q, %v", got, err)
	}
}

// A successful WhoAmI on a replacement channel alone is insufficient. Match
// the watch's actual socket to the admission audit for the expected leaf and
// wait until the original subscription has disconnected.
func waitForRenewedWatch(t *testing.T, ctx context.Context, admin kmsv1.AdminServiceClient, leaf *x509.Certificate) {
	t.Helper()
	for {
		subs, err := admin.ListSubscribers(ctx, &kmsv1.ListSubscribersRequest{})
		if err != nil {
			t.Fatal(err)
		}
		if rows := subs.GetSubscribers(); len(rows) == 1 && rows[0].GetClientName() == "renewal-test" && rows[0].GetIdentity() == "billing-api" {
			audit, err := admin.ListAuditEvents(ctx, &kmsv1.ListAuditEventsRequest{ActorIdentity: "billing-api", EventType: "auth.success"})
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range audit.GetEvents() {
				if ev.GetSourceIp() == "" || ev.GetSourceIp() != rows[0].GetRemoteAddr() {
					continue
				}
				var md map[string]string
				if err := json.Unmarshal([]byte(ev.GetMetadataJson()), &md); err != nil {
					t.Fatal(err)
				}
				if md["serial"] == core.CertSerial(leaf) && md["fingerprint"] == core.CertFingerprint(leaf) && md["uri"] == billingURI {
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			t.Fatalf("no active watch corresponding to audited certificate %s", core.CertSerial(leaf))
		case <-time.After(20 * time.Millisecond):
		}
	}
}
