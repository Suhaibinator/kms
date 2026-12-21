package kmsclient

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
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/test/bufconn"
)

// Real mTLS over bufconn, with explicit, independently trusted test leaves.
func renewalPair(t *testing.T, serial int64, ttl time.Duration) ([]byte, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: []string{"kms.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(ttl),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func renewalWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

type renewalService struct {
	*releaseLoaderServer
	kmsv1.UnimplementedAdminServiceServer
	accept       atomic.Bool
	probes       atomic.Int32
	writes       atomic.Int32
	writeStarted chan struct{}
	finishWrite  chan struct{}
	watchCerts   chan int64
}

func renewalSerial(ctx context.Context) int64 {
	p, _ := peer.FromContext(ctx)
	return p.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0].SerialNumber.Int64()
}

func (s *renewalService) WhoAmI(ctx context.Context, _ *kmsv1.WhoAmIRequest) (*kmsv1.WhoAmIResponse, error) {
	id := &kmsv1.WhoAmIResponse{Kind: "client", Name: "billing", AuthMethod: "mtls", Namespace: testResource("x").Namespace}
	if renewalSerial(ctx) == 2 && !s.accept.Load() {
		id.Name = "other"
		s.probes.Add(1)
	}
	return id, nil
}

func (s *renewalService) GetParameter(ctx context.Context, _ *kmsv1.GetParameterRequest) (*kmsv1.GetParameterResponse, error) {
	return &kmsv1.GetParameterResponse{Parameter: &kmsv1.Parameter{Value: fmt.Sprint(renewalSerial(ctx))}}, nil
}

func (s *renewalService) PutParameter(ctx context.Context, _ *kmsv1.PutParameterRequest) (*kmsv1.PutParameterResponse, error) {
	if s.writes.Add(1) == 1 {
		close(s.writeStarted)
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.finishWrite:
		return &kmsv1.PutParameterResponse{Version: uint64(renewalSerial(ctx))}, nil
	}
}

func (s *renewalService) WatchRelease(stream kmsv1.ConfigurationReleaseService_WatchReleaseServer) error {
	s.watchCerts <- renewalSerial(stream.Context())
	return s.releaseLoaderServer.WatchRelease(stream)
}

func renewalFixture(t *testing.T) (Config, *renewalService, []byte, []byte) {
	t.Helper()
	serverCert, serverKey := renewalPair(t, 100, time.Hour)
	pair, err := tls.X509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	first, key := renewalPair(t, 1, 10*time.Minute)
	next, nextKey := renewalPair(t, 2, time.Hour)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(first) || !roots.AppendCertsFromPEM(next) {
		t.Fatal("invalid client roots")
	}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
	})))
	s := &renewalService{releaseLoaderServer: newReleaseLoaderServer(), writeStarted: make(chan struct{}), finishWrite: make(chan struct{}), watchCerts: make(chan int64, 8)}
	kmsv1.RegisterParameterServiceServer(g, s)
	kmsv1.RegisterAdminServiceServer(g, s)
	kmsv1.RegisterConfigurationReleaseServiceServer(g, s)
	lis := bufconn.Listen(1 << 20)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)
	dir := t.TempDir()
	files := &ReloadingMTLSConfig{CertFile: filepath.Join(dir, "tls.crt"), KeyFile: filepath.Join(dir, "tls.key"), CAFile: filepath.Join(dir, "ca.pem"), ServerName: "kms.test", PollInterval: 25 * time.Millisecond}
	renewalWrite(t, files.CAFile, serverCert)
	renewalWrite(t, files.CertFile, first)
	renewalWrite(t, files.KeyFile, key)
	return Config{Endpoint: "passthrough:///kms.test", Timeout: 10 * time.Second, ReloadingMTLS: files, Logger: &testLogger{},
		DialOptions: []grpc.DialOption{grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) })}}, s, next, nextKey
}

func TestReloadingMTLSReleaseAndInFlightWrite(t *testing.T) {
	cfg, s, next, nextKey := renewalFixture(t)
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	logger := cfg.Logger.(*testLogger)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	loader, err := NewReleaseLoader(client, ReleaseLoaderConfig{Name: "runtime", SchemaVersion: new(uint64)})
	if err != nil {
		t.Fatal(err)
	}
	run := make(chan error, 1)
	go func() {
		run <- loader.Run(ctx, func(context.Context, ReleaseSnapshot) (PreparedRelease, error) {
			return nil, errors.New("no release expected")
		})
	}()
	registration := func(want int64) *kmsv1.ReleaseWatchRegistration {
		t.Helper()
		select {
		case <-ctx.Done():
			t.Fatal("missing release watch")
		case err := <-run:
			t.Fatalf("loader stopped during rotation: %v", err)
		case reg := <-s.watchRegs:
			if got := <-s.watchCerts; got != want {
				t.Fatalf("release serial %d, want %d", got, want)
			}
			return reg
		}
		return nil
	}
	first := registration(1)
	s.watchEvents <- &kmsv1.WatchReleaseEvent{Revision: 9, Event: &kmsv1.WatchReleaseEvent_Heartbeat{Heartbeat: &kmsv1.Heartbeat{}}}
	if !eventually(t, time.Second, func() bool { return loader.lastSeen.Load() == 9 }) {
		t.Fatal("heartbeat not received")
	}

	write := make(chan error, 1)
	go func() {
		res, err := client.PutParameter(ctx, "rate", "1")
		if err == nil && res.Version != 1 {
			err = fmt.Errorf("write switched connections: %d", res.Version)
		}
		write <- err
	}()
	select {
	case <-s.writeStarted:
	case <-ctx.Done():
		t.Fatal("missing write")
	}

	// The certificate arrives before its matching key.
	renewalWrite(t, cfg.ReloadingMTLS.CertFile, next)
	if !eventually(t, 2*time.Second, func() bool { return strings.Contains(strings.Join(logger.all(), " "), "mismatched") }) {
		t.Fatalf("missing failed renewal signal: %v", logger.all())
	}
	renewalWrite(t, cfg.ReloadingMTLS.KeyFile, nextKey)
	if !eventually(t, 2*time.Second, func() bool { return s.probes.Load() > 0 }) {
		t.Fatal("replacement not probed")
	}
	if got, err := client.GetParameter(ctx, "serial"); err != nil || got != "1" {
		t.Fatalf("lost original client while replacement maps elsewhere: %q, %v", got, err)
	}
	// A failed probe must be retried even when the bytes are unchanged.
	s.accept.Store(true)
	second := registration(2)
	if first.SessionId == "" || second.SessionId != first.SessionId || second.LastSeenRevision != 9 {
		t.Fatalf("lost release cursor: %v -> %v", first, second)
	}
	if got, err := client.GetParameter(ctx, "serial"); err != nil || got != "2" {
		t.Fatalf("new read did not use replacement: %q, %v", got, err)
	}
	close(s.finishWrite)
	if err := <-write; err != nil || s.writes.Load() != 1 {
		t.Fatalf("interrupted or replayed write: %v, calls %d", err, s.writes.Load())
	}
	cancel()
	if err := <-run; !errors.Is(err, context.Canceled) {
		t.Fatalf("release loop: %v", err)
	}
	if n := strings.Count(strings.Join(logger.all(), " "), "expires at"); n != 1 {
		t.Fatalf("expected one expiry warning: %v", logger.all())
	}
}

func TestReloadingMTLSValidationAndClose(t *testing.T) {
	cfg, s, next, key := renewalFixture(t)
	files := cfg.ReloadingMTLS
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	initial, initialKey := read(files.CertFile), read(files.KeyFile)
	for _, bad := range []Config{
		{Endpoint: "kms.test", ReloadingMTLS: &ReloadingMTLSConfig{}},
		{Endpoint: "kms.test", ReloadingMTLS: files, Token: "not-for-reload"},
		{Endpoint: "kms.test", ReloadingMTLS: files, TLS: &tls.Config{}},
		{Endpoint: "kms.test", ReloadingMTLS: files, Insecure: true},
	} {
		if c, err := NewClient(bad); err == nil {
			_ = c.Close()
			t.Fatal("invalid combination accepted")
		}
	}
	files.ExpectedIdentity = "not-billing"
	if c, err := NewClient(cfg); !errors.Is(err, ErrUnauthenticated) {
		if c != nil {
			_ = c.Close()
		}
		t.Fatalf("unexpected initial identity: %v", err)
	}
	files.ExpectedIdentity = "billing"
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	write := make(chan error, 1)
	go func() { _, err := client.PutParameter(t.Context(), "mode", "test"); write <- err }()
	select {
	case <-s.writeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("write did not start")
	}
	s.accept.Store(true)
	renewalWrite(t, files.CertFile, next)
	renewalWrite(t, files.KeyFile, key)
	if !eventually(t, 2*time.Second, func() bool { v, err := client.GetParameter(t.Context(), "serial"); return v == "2" && err == nil }) {
		t.Fatal("new read blocked behind old write")
	}
	// A subsequent rotation must work even if the first connection has not
	// finished draining.
	renewalWrite(t, files.CertFile, initial)
	renewalWrite(t, files.KeyFile, initialKey)
	if !eventually(t, 2*time.Second, func() bool { v, err := client.GetParameter(t.Context(), "serial"); return v == "1" && err == nil }) {
		t.Fatal("previous generation's drain blocked the next rotation")
	}
	done := make(chan error, 1)
	go func() { done <- client.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown stuck draining old channel")
	}
	if err := <-write; err == nil {
		t.Fatal("shutdown did not cancel pending write")
	}

	expired, expiredKey := renewalPair(t, 3, -time.Minute)
	renewalWrite(t, files.CertFile, expired)
	renewalWrite(t, files.KeyFile, expiredKey)
	if c, err := NewClient(cfg); err == nil {
		_ = c.Close()
		t.Fatal("expired certificate accepted")
	}
}

func TestReloadingMTLSFilesChangedDuringProbe(t *testing.T) {
	cfg, s, next, key := renewalFixture(t)
	files := cfg.ReloadingMTLS
	files.PollInterval = time.Hour
	roots, err := os.ReadFile(files.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	s.accept.Store(true)
	// Simulate another projected-volume update after WhoAmI authenticated
	// the candidate but before the SDK could publish the new channel.
	var probes atomic.Int32
	cfg.DialOptions = append(cfg.DialOptions, grpc.WithUnaryInterceptor(func(ctx context.Context, method string, req, resp any, cc *grpc.ClientConn, invoke grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		if err := invoke(ctx, method, req, resp, cc, opts...); err != nil {
			return err
		}
		if method == kmsv1.AdminService_WhoAmI_FullMethodName && probes.Add(1) == 2 {
			return os.WriteFile(files.CAFile, nil, 0600)
		}
		return nil
	}))
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	renewalWrite(t, files.CertFile, next)
	renewalWrite(t, files.KeyFile, key)
	client.cc.(*reloadingConn).check <- struct{}{}
	logger := cfg.Logger.(*testLogger)
	if !eventually(t, 2*time.Second, func() bool {
		return strings.Contains(strings.Join(logger.all(), " "), "changed or expired during verification")
	}) {
		t.Fatalf("candidate not discarded: %v", logger.all())
	}
	if got, err := client.GetParameter(t.Context(), "serial"); err != nil || got != "1" {
		t.Fatalf("published stale candidate: %q, %v", got, err)
	}
	renewalWrite(t, files.CAFile, roots)
	client.cc.(*reloadingConn).check <- struct{}{}
	if !eventually(t, 2*time.Second, func() bool { v, err := client.GetParameter(t.Context(), "serial"); return v == "2" && err == nil }) {
		t.Fatal("did not recover after the server CA was restored")
	}
}
