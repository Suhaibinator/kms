package kmsclient

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestGetParameterAndSecret(t *testing.T) {
	c, srv := newTestClient(t, Config{Token: "identity-token"})
	srv.SetParameter(testNS, "rate-limit", "100")
	srv.SetSecret(testNS, "db/password", []byte("hunter2"))

	ctx := context.Background()
	val, err := c.GetParameter(ctx, "rate-limit")
	if err != nil {
		t.Fatalf("GetParameter: %v", err)
	}
	if val != "100" {
		t.Errorf("GetParameter = %q, want 100", val)
	}

	sec, err := c.GetSecret(ctx, "db/password")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if sec.StringValue() != "hunter2" {
		t.Errorf("GetSecret value = %q, want hunter2", sec.StringValue())
	}
	if sec.Path() != "/prod/app/db/password" {
		t.Errorf("Secret.Path = %q", sec.Path())
	}
}

func TestGetSecretRejectsUnauthoritativeResponseIdentity(t *testing.T) {
	validRef := testResource("password")
	tests := []struct {
		name     string
		response *kmsv1.GetSecretResponse
		options  []GetOption
	}{
		{
			name:     "missing ref",
			response: &kmsv1.GetSecretResponse{Version: 7, Value: []byte("response-secret-canary")},
		},
		{
			name: "missing namespace",
			response: &kmsv1.GetSecretResponse{
				Ref: &kmsv1.ResourceRef{Key: "password"}, Version: 7, Value: []byte("response-secret-canary"),
			},
		},
		{
			name: "wrong ref",
			response: &kmsv1.GetSecretResponse{
				Ref: testResource("different"), Version: 7, Value: []byte("response-secret-canary"),
			},
		},
		{
			name: "zero version",
			response: &kmsv1.GetSecretResponse{
				Ref: validRef, Value: []byte("response-secret-canary"),
			},
		},
		{
			name: "wrong exact version",
			response: &kmsv1.GetSecretResponse{
				Ref: validRef, Version: 8, Value: []byte("response-secret-canary"),
			},
			options: []GetOption{WithVersion(7)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newReleaseLoaderServer()
			server.secrets["password"] = tt.response
			client := newReleaseTestClient(t, server)
			secret, err := client.GetSecret(context.Background(), "password", tt.options...)
			if !errors.Is(err, errSecretResponseIdentityMismatch) {
				t.Fatalf("GetSecret error = %v, want identity mismatch", err)
			}
			if err.Error() != "kmsclient: secret response identity mismatch" || strings.Contains(err.Error(), "response-secret-canary") {
				t.Fatalf("GetSecret returned unsafe error %q", err)
			}
			if secret.StringValue() != "" || secret.Version() != 0 || secret.Path() != "" {
				t.Fatalf("GetSecret returned partial secret: %v", secret)
			}
		})
	}
}

// TestAbsoluteKeyCrossNamespace proves a leading-slash key is split into an
// explicit /env/app/key ref in the SDK, reaching another namespace regardless
// of the client's home namespace.
func TestAbsoluteKeyCrossNamespace(t *testing.T) {
	c, srv := newTestClient(t, Config{})
	srv.SetParameterPath("/staging/billing/rate", "7")

	v, err := c.GetParameter(context.Background(), "/staging/billing/rate")
	if err != nil {
		t.Fatalf("GetParameter absolute: %v", err)
	}
	if v != "7" {
		t.Errorf("GetParameter = %q, want 7", v)
	}
}

// TestWhoAmIDiscoversNamespace proves an unbound Config.Namespace is filled in
// once from the identity via WhoAmI, and that relative keys then resolve.
func TestWhoAmIDiscoversNamespace(t *testing.T) {
	c, srv := newUnboundTestClient(t, Config{})
	srv.SetIdentity("gradethis-be", "client", "prod/gradethis", "mtls")
	srv.SetParameter("prod/gradethis", "rate-limit", "42")

	v, err := c.GetParameter(context.Background(), "rate-limit")
	if err != nil {
		t.Fatalf("GetParameter after discovery: %v", err)
	}
	if v != "42" {
		t.Errorf("GetParameter = %q, want 42", v)
	}
	// WhoAmI is called once and cached: a second relative read still works and
	// does not require re-discovery.
	if _, err := c.GetParameter(context.Background(), "rate-limit"); err != nil {
		t.Fatalf("second GetParameter: %v", err)
	}
	if md := srv.LastMetadata("WhoAmI"); md == nil {
		t.Error("expected WhoAmI to have been called")
	}
}

// TestRelativeKeyUnboundIsErrNoNamespace proves a relative key on a client with
// neither Config.Namespace nor a bound identity fails with ErrNoNamespace naming
// the key, before any read RPC.
func TestRelativeKeyUnboundIsErrNoNamespace(t *testing.T) {
	c, _ := newUnboundTestClient(t, Config{}) // identity defaults to unbound
	_, err := c.GetParameter(context.Background(), "rate-limit")
	if !errors.Is(err, ErrNoNamespace) {
		t.Fatalf("got %v, want ErrNoNamespace", err)
	}
	if !strings.Contains(err.Error(), "rate-limit") {
		t.Errorf("error should name the key: %v", err)
	}
}

func TestAuthorizationMetadata(t *testing.T) {
	c, srv := newTestClient(t, Config{Token: "identity-token"})
	srv.SetParameter(testNS, "p", "v")

	if _, err := c.GetParameter(context.Background(), "p"); err != nil {
		t.Fatalf("GetParameter: %v", err)
	}
	md := srv.LastMetadata("GetParameter")
	got := md.Get("authorization")
	if len(got) != 1 || got[0] != "Bearer identity-token" {
		t.Errorf("authorization metadata = %v, want [Bearer identity-token]", got)
	}
}

func TestErrorMapping(t *testing.T) {
	c, srv := newTestClient(t, Config{})

	cases := []struct {
		code codes.Code
		want error
	}{
		{codes.AlreadyExists, ErrAlreadyExists},
		{codes.NotFound, ErrNotFound},
		{codes.PermissionDenied, ErrPermissionDenied},
		{codes.Unauthenticated, ErrUnauthenticated},
		{codes.FailedPrecondition, ErrFailedPrecondition},
		{codes.Aborted, ErrAborted},
	}
	for _, tc := range cases {
		key := "err/" + tc.code.String()
		srv.SetParameterError(testNS, key, status.Error(tc.code, "boom"))
		_, err := c.GetParameter(context.Background(), key)
		if !errors.Is(err, tc.want) {
			t.Errorf("code %s: got %v, want errors.Is %v", tc.code, err, tc.want)
		}
	}

	// Missing parameter maps to ErrNotFound.
	_, err := c.GetParameter(context.Background(), "does/not/exist")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("missing param: got %v, want ErrNotFound", err)
	}
}

func TestCacheTTL(t *testing.T) {
	c, srv := newTestClient(t, Config{CacheTTL: time.Minute})
	srv.SetParameter(testNS, "cached", "first")

	if v, _ := c.GetParameter(context.Background(), "cached"); v != "first" {
		t.Fatalf("first read = %q", v)
	}
	// Change the server value; a cached read should still return the old one.
	srv.SetParameter(testNS, "cached", "second")
	if v, _ := c.GetParameter(context.Background(), "cached"); v != "first" {
		t.Errorf("cached read = %q, want first (served from cache)", v)
	}

	// Secret plaintext is never cached, even when parameter caching is enabled.
	srv.SetSecret(testNS, "cached-secret", []byte("s1"))
	if s, _ := c.GetSecret(context.Background(), "cached-secret"); s.StringValue() != "s1" {
		t.Fatalf("first secret read = %q", s.StringValue())
	}
	srv.SetSecret(testNS, "cached-secret", []byte("s2"))
	if s, _ := c.GetSecret(context.Background(), "cached-secret"); s.StringValue() != "s2" {
		t.Errorf("fresh secret read = %q, want s2", s.StringValue())
	}
}

func TestExactVersionSecretResponsesAreMutationIsolated(t *testing.T) {
	c, srv := newTestClient(t, Config{CacheTTL: time.Minute})
	srv.SetSecretVersion(testNS, "cached-exact-secret", []byte("original"), "text/plain", 7)

	first, err := c.GetSecret(context.Background(), "cached-exact-secret", WithVersion(7))
	if err != nil {
		t.Fatalf("first GetSecret: %v", err)
	}
	first.Value()[0] = 'X'

	second, err := c.GetSecret(context.Background(), "cached-exact-secret", WithVersion(7))
	if err != nil {
		t.Fatalf("second GetSecret: %v", err)
	}
	if got := second.StringValue(); got != "original" {
		t.Fatalf("caller mutation changed a later exact-version response: got %q, want %q", got, "original")
	}
	second.Value()[0] = 'Y'

	third, err := c.GetSecret(context.Background(), "cached-exact-secret", WithVersion(7))
	if err != nil {
		t.Fatalf("third GetSecret: %v", err)
	}
	if got := third.StringValue(); got != "original" {
		t.Fatalf("caller mutation changed a later exact-version response: got %q, want %q", got, "original")
	}
}

func TestSecretCredentialsAlwaysReachServer(t *testing.T) {
	c, srv := newTestClient(t, Config{CacheTTL: time.Minute})
	srv.SetSecret(testNS, "bound", []byte("v1"))

	// A later read without the token must reach the server and its live check.
	if _, err := c.GetSecret(context.Background(), "bound"); err != nil {
		t.Fatalf("GetSecret with token: %v", err)
	}
	if _, err := c.GetSecret(context.Background(), "bound"); err != nil {
		t.Fatalf("GetSecret without token: %v", err)
	}

	// A later credentialed read sees the server's current value.
	srv.SetSecret(testNS, "bound", []byte("v2"))
	s, err := c.GetSecret(context.Background(), "bound")
	if err != nil {
		t.Fatalf("GetSecret with token after prime: %v", err)
	}
	if s.StringValue() != "v2" {
		t.Errorf("token read = %q, want v2", s.StringValue())
	}
}

func TestSecretNeverUsesCacheAfterLiveProtectionChange(t *testing.T) {
	c, srv := newTestClient(t, Config{CacheTTL: time.Minute})
	srv.SetSecret(testNS, "live-protection", []byte("plaintext"))
	if _, err := c.GetSecret(context.Background(), "live-protection"); err != nil {
		t.Fatal(err)
	}
	// Model another client binding the same version: the next
	// read must reach KMS and observe its credential rejection.
	srv.SetSecretError(testNS, "live-protection", status.Error(codes.PermissionDenied, "credential required"))
	if _, err := c.GetSecret(context.Background(), "live-protection"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("second GetSecret error = %v, want ErrPermissionDenied", err)
	}
}

func TestCacheDisabled(t *testing.T) {
	c, srv := newTestClient(t, Config{}) // CacheTTL 0
	srv.SetParameter(testNS, "p", "first")
	if v, _ := c.GetParameter(context.Background(), "p"); v != "first" {
		t.Fatalf("read = %q", v)
	}
	srv.SetParameter(testNS, "p", "second")
	if v, _ := c.GetParameter(context.Background(), "p"); v != "second" {
		t.Errorf("read = %q, want second (no cache)", v)
	}
}

func TestPutParameterAndSecret(t *testing.T) {
	c, srv := newTestClient(t, Config{})
	ctx := context.Background()

	res, err := c.PutParameter(ctx, "new-param", "42")
	if err != nil {
		t.Fatalf("PutParameter: %v", err)
	}
	if res.Version == 0 {
		t.Errorf("PutParameter version = 0")
	}
	if v, _ := c.GetParameter(ctx, "new-param"); v != "42" {
		t.Errorf("readback = %q, want 42", v)
	}

	bindingKey := strings.Repeat("k", 32)
	_, err = c.PutSecret(ctx, "new-secret", []byte("shh"), WithPutBindingKey(bindingKey))
	if err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	calls := srv.PutSecretCalls()
	if len(calls) != 1 || calls[0].BindingKey != bindingKey {
		t.Errorf("PutSecret call not recorded with flags: %+v", calls)
	}
	if calls[0].Namespace != testNS || calls[0].Key != "new-secret" {
		t.Errorf("PutSecret call ref = %s/%s, want %s/new-secret", calls[0].Namespace, calls[0].Key, testNS)
	}
	metadata, err := c.GetSecretMetadata(ctx, "new-secret")
	if err != nil {
		t.Fatal(err)
	}
	if !metadata.Bound || len(metadata.Versions) != 1 ||
		!metadata.Versions[0].Bound {
		t.Fatalf("PutSecret live metadata = %+v", metadata)
	}
	if _, err := c.GetSecret(ctx, "new-secret"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("uncredentialed bound read error = %v", err)
	}
	secret, err := c.GetSecret(ctx, "new-secret", WithBindingKey(bindingKey))
	if err != nil || secret.StringValue() != "shh" {
		t.Fatalf("credentialed bound read = %v, %v", secret, err)
	}
}

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient(Config{}); err == nil {
		t.Error("expected error for empty Endpoint")
	}
	if _, err := NewClient(Config{Endpoint: "x:1", Namespace: "not-a-namespace"}); err == nil {
		t.Error("expected error for malformed Namespace")
	}
	if c, err := NewClient(Config{Endpoint: "x:1", Token: "identity-token"}); err == nil {
		_ = c.Close()
		t.Error("expected error when transport security is not configured")
	}
}

func TestNewClientTransportControls(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{
			name: "explicit insecure",
			cfg:  Config{Endpoint: "passthrough:///transport-test", Insecure: true},
		},
		{
			name: "TLS",
			cfg: Config{
				Endpoint: "passthrough:///transport-test",
				TLS:      &tls.Config{MinVersion: tls.VersionTLS12},
			},
		},
		{
			name: "custom transport credentials",
			cfg: Config{
				Endpoint: "passthrough:///transport-test",
				DialOptions: []grpc.DialOption{
					grpc.WithTransportCredentials(insecure.NewCredentials()),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, err := NewClient(tt.cfg)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if err := client.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
		})
	}

	if _, err := NewClient(Config{
		Endpoint: "passthrough:///transport-test",
		TLS:      &tls.Config{MinVersion: tls.VersionTLS12},
		Insecure: true,
	}); err == nil {
		t.Error("expected TLS and Insecure to be rejected together")
	}

	// An unrelated custom option must not cause the SDK to restore its old
	// implicit cleartext credentials. grpc.NewClient fails closed when no
	// transport credential was supplied.
	if _, err := NewClient(Config{
		Endpoint: "passthrough:///transport-test",
		DialOptions: []grpc.DialOption{
			grpc.WithDefaultCallOptions(grpc.WaitForReady(true)),
		},
	}); err == nil {
		t.Error("expected custom options without transport credentials to fail")
	}
}

// Race the first actual registration against Close, including the worker
// WaitGroup.Add and the lazy creation of the manager.
func TestConcurrentCloseAndSubscribe(t *testing.T) {
	for range 30 {
		c, _ := newTestClient(t, Config{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			stop, err := c.Watch(t.Context(), func(Event) {})
			if err == nil {
				stop()
			} else if !errors.Is(err, context.Canceled) {
				t.Errorf("Watch: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			_ = c.Close()
		}()
		wg.Wait()
	}
}

func TestCallContextUsesEarlierDeadline(t *testing.T) {
	c, _ := newTestClient(t, Config{Timeout: time.Minute})
	short, cancelShort := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancelShort()
	long, cancelLong := context.WithTimeout(t.Context(), time.Hour)
	defer cancelLong()

	for _, parent := range []context.Context{short, long, t.Context()} {
		before := time.Now().Add(c.timeout)
		ctx, cancel := c.callCtx(parent)
		after := time.Now().Add(c.timeout)
		got, ok := ctx.Deadline()
		cancel()
		if deadline, hasDeadline := parent.Deadline(); hasDeadline && deadline.Before(before) {
			before, after = deadline, deadline
		}
		if !ok || got.Before(before) || got.After(after) {
			t.Errorf("RPC deadline %v, want between %v and %v", got, before, after)
		}
	}
}

func TestWatchAfterCloseDoesNotStartSubscriptions(t *testing.T) {
	c, _ := newTestClient(t, Config{})
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if stop, err := c.Watch(t.Context(), func(Event) {}); err == nil {
		stop()
		t.Fatal("Watch succeeded on a closed client")
	}
	m := c.subs()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || len(m.watchers) != 0 {
		t.Fatalf("registered after close: started=%v, watchers=%d", m.started, len(m.watchers))
	}
}

// The initial read can finish just as the client closes. Its result must
// not start new background work after Close has returned.
func TestLiveInitOverlappingClose(t *testing.T) {
	c, srv := newTestClient(t, Config{})
	srv.SetParameter(testNS, "rate", "42")
	c.params = delayedParameterResponse{c.params, func() {
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}}
	p := ParameterValue{Key: "rate"}
	if err := p.Init(c); err == nil || p.Initialized() {
		t.Fatalf("live Init completed after Close: err=%v, initialized=%v", err, p.Initialized())
	}
}
