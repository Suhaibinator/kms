package kmsclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// ReloadingMTLSConfig selects automatic credential renewal in Config.
// Files are reopened by path to follow projected-volume symlink replacements.
// The workload issuer renews the files. The SDK verifies each new connection
// as the same mTLS client before switching traffic.
type ReloadingMTLSConfig struct {
	CertFile         string
	KeyFile          string
	CAFile           string        // Server CA bundle. Empty uses the system roots.
	ServerName       string        // Defaults to the endpoint host.
	ExpectedIdentity string        // Optional KMS client name to require even on first connection.
	PollInterval     time.Duration // Defaults to 30 seconds. Must be nonnegative.
}

type clientConn interface {
	grpc.ClientConnInterface
	Close() error
}

type mtlsIdentity struct {
	name, env, app string
}

type mtlsGeneration struct {
	conn        *grpc.ClientConn
	identity    mtlsIdentity
	expires     time.Time
	digest      [3][sha256.Size]byte
	unary       sync.WaitGroup
	streams     context.Context
	stopStreams context.CancelFunc
}

// All generated clients share this dispatcher. Publication never interrupts
// or replays an in-flight unary RPC, including writes. Cancelling retired
// streams activates the SDK's existing revision and release-session resume
// loops for the two kinds of streaming RPC.
type reloadingConn struct {
	files   ReloadingMTLSConfig
	target  string
	opts    []grpc.DialOption
	timeout time.Duration
	logger  Logger

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	check  chan struct{}
	drains sync.WaitGroup

	mu      sync.Mutex
	current *mtlsGeneration
}

func newReloadingConn(cfg Config, target string, opts []grpc.DialOption) (*reloadingConn, error) {
	files := *cfg.ReloadingMTLS
	if files.CertFile == "" || files.KeyFile == "" || files.PollInterval < 0 {
		return nil, errors.New("kmsclient: ReloadingMTLS requires CertFile, KeyFile and a nonnegative PollInterval")
	}
	if files.PollInterval == 0 {
		files.PollInterval = 30 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &reloadingConn{
		files: files, target: target, opts: opts, timeout: cfg.Timeout, logger: cfg.Logger,
		ctx: ctx, cancel: cancel, done: make(chan struct{}), check: make(chan struct{}, 1),
	}
	first, err := r.load(nil)
	if err != nil {
		cancel()
		return nil, err
	}
	r.current = first
	go r.watch(first)
	return r, nil
}

type mtlsMaterial struct {
	cert, key, roots []byte
	digest           [3][sha256.Size]byte
}

func (f ReloadingMTLSConfig) read() (mtlsMaterial, error) {
	var m mtlsMaterial
	var err error
	m.cert, err = os.ReadFile(f.CertFile)
	if err != nil {
		return m, fmt.Errorf("read mTLS certificate: %w", err)
	}
	m.key, err = os.ReadFile(f.KeyFile)
	if err != nil {
		return m, fmt.Errorf("read mTLS key: %w", err)
	}
	if f.CAFile != "" {
		m.roots, err = os.ReadFile(f.CAFile)
		if err != nil {
			return m, fmt.Errorf("read server CA: %w", err)
		}
	}
	m.digest = [3][sha256.Size]byte{sha256.Sum256(m.cert), sha256.Sum256(m.key), sha256.Sum256(m.roots)}
	return m, nil
}

// load returns nil, nil when the bytes match the last verified generation.
// A failed candidate is never cached, so transient read and probe errors
// recover on the next poll even if the files have stopped changing.
func (r *reloadingConn) load(previous *mtlsGeneration) (*mtlsGeneration, error) {
	m, err := r.files.read()
	defer clear(m.key)
	if err != nil {
		return nil, err
	}
	if previous != nil && previous.digest == m.digest {
		return nil, nil
	}
	pair, err := tls.X509KeyPair(m.cert, m.key)
	if err != nil {
		return nil, errors.New("invalid or mismatched mTLS certificate and key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("mTLS certificate is not currently valid")
	}
	pair.Leaf = leaf
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: r.files.ServerName}
	if r.files.CAFile != "" {
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(m.roots) {
			return nil, errors.New("no certificates found in server CA file")
		}
	}
	// Never let a reconnect install an unprobed identity on a live channel.
	// Ask the worker to re-read the projected files immediately and serve
	// only this generation's coherent pair on this handshake.
	var verified atomic.Bool
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		// Only a reconnect of an already verified channel should trigger a
		// check. A failed probe must not start an immediate retry loop.
		if verified.Load() {
			select {
			case r.check <- struct{}{}:
			default:
			}
		}
		if !time.Now().Before(leaf.NotAfter) {
			return nil, errors.New("mTLS certificate expired")
		}
		return &pair, nil
	}
	conn, err := grpc.NewClient(r.target, append(r.opts, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))...)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.ctx, r.timeout)
	defer cancel()
	who, err := kmsv1.NewAdminServiceClient(conn).WhoAmI(ctx, &kmsv1.WhoAmIRequest{})
	if err != nil {
		_ = conn.Close()
		return nil, mapError(status.Error(status.Code(err), "mTLS identity check failed"))
	}
	ns := who.GetNamespace()
	id := mtlsIdentity{who.GetName(), ns.GetEnv(), ns.GetApp()}
	if who.GetAuthMethod() != "mtls" || who.GetKind() != "client" || id.name == "" ||
		(r.files.ExpectedIdentity != "" && r.files.ExpectedIdentity != id.name) ||
		(previous != nil && previous.identity != id) {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: expected the same valid mTLS client and namespace", ErrUnauthenticated)
	}
	// The projected volume may have advanced again during the probe.
	current, err := r.files.read()
	clear(current.key)
	if err != nil || current.digest != m.digest || !time.Now().Before(leaf.NotAfter) {
		_ = conn.Close()
		return nil, errors.New("mTLS files changed or expired during verification")
	}
	verified.Store(true)
	streams, stopStreams := context.WithDeadline(r.ctx, leaf.NotAfter)
	return &mtlsGeneration{conn: conn, identity: id, expires: leaf.NotAfter, digest: m.digest, streams: streams, stopStreams: stopStreams}, nil
}

// A planned channel change should resume watches immediately, even when a
// previous transport interruption left a watch sleeping in retry backoff.
// Static clients have no renewal signal.
func (c *Client) renewalSignal() <-chan struct{} {
	r, ok := c.cc.(*reloadingConn)
	if !ok {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current.streams.Err() != nil {
		return nil
	}
	return r.current.streams.Done()
}

func (r *reloadingConn) watch(active *mtlsGeneration) {
	defer close(r.done)
	ticker := time.NewTicker(r.files.PollInterval)
	defer ticker.Stop()
	warned, failing := false, false
	for r.ctx.Err() == nil {
		if !warned && time.Until(active.expires) <= 15*time.Minute {
			r.logger.Printf("kmsclient: active mTLS certificate expires at %s", active.expires.UTC().Format(time.RFC3339))
			warned = true
		}
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
		case <-r.check:
		}
		next, err := r.load(active)
		if err != nil {
			if !failing && r.ctx.Err() == nil {
				r.logger.Printf("kmsclient: mTLS renewal deferred, retaining the verified pair until expiry: %v", err)
			}
			failing = true
			continue
		}
		failing = false
		if next == nil {
			continue
		}
		r.mu.Lock()
		r.current = next
		r.mu.Unlock()

		// Neither stream migration nor the next renewal waits for unary
		// calls on the previous connection. Shutdown can interrupt a drain.
		active.stopStreams()
		old := active
		r.drains.Go(func() {
			stop := context.AfterFunc(r.ctx, func() { _ = old.conn.Close() })
			old.unary.Wait()
			stop()
			_ = old.conn.Close()
		})
		active, warned = next, false
		r.logger.Printf("kmsclient: activated renewed mTLS credentials valid until %s", next.expires.UTC().Format(time.RFC3339))
	}
}

func (r *reloadingConn) Invoke(ctx context.Context, method string, req, reply any, opts ...grpc.CallOption) error {
	r.mu.Lock()
	g := r.current
	g.unary.Add(1)
	r.mu.Unlock()
	defer g.unary.Done()
	if !time.Now().Before(g.expires) {
		return status.Error(codes.Unauthenticated, "mTLS certificate expired")
	}
	return g.conn.Invoke(ctx, method, req, reply, opts...)
}

func (r *reloadingConn) NewStream(ctx context.Context, desc *grpc.StreamDesc, method string, opts ...grpc.CallOption) (grpc.ClientStream, error) {
	r.mu.Lock()
	g := r.current
	r.mu.Unlock()
	if !time.Now().Before(g.expires) {
		return nil, status.Error(codes.Unauthenticated, "mTLS certificate expired")
	}
	streamCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(g.streams, cancel)
	finish := func(error) {
		stop()
		cancel()
	}
	stream, err := g.conn.NewStream(streamCtx, desc, method, append(opts, grpc.OnFinish(finish))...)
	if err != nil {
		finish(err)
	}
	return stream, err
}

func (r *reloadingConn) Close() error {
	r.cancel()
	<-r.done
	err := r.current.conn.Close()
	r.drains.Wait()
	return err
}
