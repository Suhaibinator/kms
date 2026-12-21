package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
)

// The gRPC server observes real TLS peer certificates. A renewal must actually
// reach it on another channel, even if the service account URI stays the same.
type identityServer struct {
	kmsv1.UnimplementedAdminServiceServer
	serial atomic.Int64
}

func (s *identityServer) WhoAmI(ctx context.Context, _ *kmsv1.WhoAmIRequest) (*kmsv1.WhoAmIResponse, error) {
	p, _ := peer.FromContext(ctx)
	leaf := p.AuthInfo.(credentials.TLSInfo).State.VerifiedChains[0][0]
	s.serial.Store(leaf.SerialNumber.Int64())
	name := "billing-api"
	if leaf.URIs[0].Path != "/ns/billing/sa/api" {
		name = "other"
	}
	return &kmsv1.WhoAmIResponse{Name: name, Kind: "client", AuthMethod: "mtls"}, nil
}

func TestRenewal(t *testing.T) {
	// A test CA signs the server and the three workload key pairs.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots.AppendCertsFromPEM(rootPEM)
	issue := func(serial int64, account string) ([]byte, []byte) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature}
		if account == "" {
			leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		} else {
			leaf.URIs = []*url.URL{{Scheme: "spiffe", Host: "example.org", Path: "/ns/billing/sa/" + account}}
			leaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: raw})
	}
	server, err := tls.X509KeyPair(issue(2, ""))
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	})))
	observer := new(identityServer)
	kmsv1.RegisterAdminServiceServer(s, observer)
	go func() { _ = s.Serve(l) }()
	defer s.Stop()

	dir := t.TempDir()
	w := workload{endpoint: l.Addr().String(), identity: "billing-api", ca: filepath.Join(dir, "ca.crt"),
		cert: filepath.Join(dir, "tls.crt"), key: filepath.Join(dir, "tls.key")}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(w.ca, rootPEM)
	cert, key := issue(3, "other")
	write(w.cert, cert)
	write(w.key, key)
	if client, err := w.connect(time.Minute); err == nil {
		_ = client.Close()
		t.Fatal("unexpected initial identity accepted")
	}
	cert, key = issue(4, "api")
	write(w.cert, cert)
	write(w.key, key)
	client, err := w.connect(20 * time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	if got := observer.serial.Load(); got != 4 {
		t.Fatalf("initial serial = %d, want 4", got)
	}

	// The application makes no calls to trigger renewal.
	cert, key = issue(5, "api")
	write(w.cert, cert)
	write(w.key, key)
	deadline := time.Now().Add(5 * time.Second)
	for observer.serial.Load() != 5 {
		if time.Now().After(deadline) {
			t.Fatalf("renewed serial = %d, want 5", observer.serial.Load())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
