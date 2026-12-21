package grpcserver

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"runtime/debug"
	"strings"
	"time"

	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/Suhaibinator/kms/internal/core"
)

// publicMethods bypass authentication and readiness gating: health probes must
// answer even before the master key is loaded and without credentials.
var publicMethods = map[string]bool{
	"/kms.v1.AdminService/Health":           true,
	"/kms.v1.AdminService/GetCACertificate": true,
	"/grpc.health.v1.Health/Check":          true,
}

// unaryInterceptor applies, in order: panic recovery, request-ID tagging,
// authentication, and readiness gating.
func (s *Server) unaryInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
	// Registered before the recovery defer so it runs after it: a panicked
	// handler must be observed under the Internal status the caller actually
	// receives, not as the nil error that is in flight while the panic unwinds.
	if m := s.cfg.Metrics; m != nil {
		start := time.Now()
		defer func() { m.ObserveGRPC(info.FullMethod, status.Code(err), time.Since(start)) }()
	}

	reqID := newRequestID()
	ctx = withRequestID(ctx, reqID)

	defer func() {
		if r := recover(); r != nil {
			s.log.Error("panic in unary handler", zap.String("method", info.FullMethod),
				zap.String("request_id", reqID), zap.Any("panic", r), zap.String("stack", string(debug.Stack())))
			err = status.Error(codes.Internal, "internal error")
			resp = nil
		}
	}()

	if publicMethods[info.FullMethod] {
		return handler(ctx, req)
	}

	// Readiness before authentication: during a database outage or while the
	// master key is missing, callers get Unavailable rather than a misleading
	// Unauthenticated from an auth path that cannot reach storage.
	if rerr := s.svc.Ready(ctx); rerr != nil {
		return nil, status.Error(codes.Unavailable, "service not ready")
	}
	ctx, err = s.authenticate(ctx, reqID)
	if err != nil {
		return nil, err
	}
	return handler(ctx, req)
}

// streamInterceptor mirrors unaryInterceptor for streaming RPCs, wrapping the
// stream so the handler observes the authenticated context.
func (s *Server) streamInterceptor(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
	reqID := newRequestID()
	ctx := withRequestID(ss.Context(), reqID)

	defer func() {
		if r := recover(); r != nil {
			s.log.Error("panic in stream handler", zap.String("method", info.FullMethod),
				zap.String("request_id", reqID), zap.Any("panic", r), zap.String("stack", string(debug.Stack())))
			err = status.Error(codes.Internal, "internal error")
		}
	}()

	if publicMethods[info.FullMethod] {
		return s.runStream(handler, srv, &wrappedStream{ServerStream: ss, ctx: ctx}, info.FullMethod)
	}

	if rerr := s.svc.Ready(ctx); rerr != nil {
		return status.Error(codes.Unavailable, "service not ready")
	}
	ctx, err = s.authenticate(ctx, reqID)
	if err != nil {
		return err
	}
	return s.runStream(handler, srv, &wrappedStream{ServerStream: ss, ctx: ctx}, info.FullMethod)
}

// runStream invokes the stream handler while holding the active-stream gauge.
// The decrement is deferred inside this frame, so it also runs when the stream
// ends by cancellation or by a panic unwinding to the recovery defer above —
// an unpaired increment would drift the gauge upward for the life of the
// process. A stream refused before the handler (not ready, unauthenticated)
// never opened, so it is never counted.
func (s *Server) runStream(handler grpc.StreamHandler, srv any, ss grpc.ServerStream, fullMethod string) error {
	if m := s.cfg.Metrics; m != nil {
		m.GRPCStreamStarted(fullMethod)
		defer m.GRPCStreamEnded(fullMethod)
	}
	return handler(srv, ss)
}

// wrappedStream overrides Context so downstream handlers see the authenticated,
// request-tagged context.
type wrappedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *wrappedStream) Context() context.Context { return w.ctx }

// authenticate hands the caller's raw credentials to core.ResolvePrincipal and
// stashes the resulting principal in the context. Both a client certificate
// (chain-verified by the TLS handshake against the selected client CA pool) and a
// bearer token are passed when present: core verifies them independently, and a
// caller holding both gets an mTLS-method principal that retains its token.
// Admin identities are admitted only when they present both while
// security.admin_require_client_cert is in force. Failures return a generic
// Unauthenticated status that never says which credential was at fault; the
// resulting method drives the per-namespace auth-method gate downstream.
func (s *Server) authenticate(ctx context.Context, reqID string) (context.Context, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	remoteAddr := remoteAddrFrom(ctx)
	in := core.CredentialInput{
		Token:      bearerToken(md),
		PeerCert:   peerCertFromContext(ctx),
		RemoteAddr: remoteAddr,
		UserAgent:  firstMD(md, "user-agent"),
		RequestID:  reqID,
	}
	if p, ok := peer.FromContext(ctx); ok {
		if bound, ok := p.AuthInfo.(boundTLSInfo); ok {
			bound.conn.Credentials(&in, &bound.State)
		}
	}
	pr, err := s.svc.ResolvePrincipal(ctx, in)
	if err != nil {
		return ctx, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	return withPrincipal(ctx, pr), nil
}

// peerCertFromContext returns the verified leaf client certificate from the TLS
// peer, or nil when the connection is plaintext or the client presented none.
// Under tls.VerifyClientCertIfGiven a present certificate has already been
// validated against the client-CA pool, so its mere presence here means it
// chained to a trusted CA.
func peerCertFromContext(ctx context.Context) *x509.Certificate {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return nil
	}
	var tlsInfo credentials.TLSInfo
	switch info := p.AuthInfo.(type) {
	case credentials.TLSInfo:
		tlsInfo = info
	case boundTLSInfo:
		tlsInfo = info.TLSInfo
	default:
		return nil
	}
	// Require a verified chain, not mere presence: only a certificate that
	// chained to the client-CA pool is trustworthy. This holds regardless of the
	// listener's ClientAuth mode, so the guarantee survives a future switch away
	// from VerifyClientCertIfGiven (e.g. RequestClientCert, which does not verify).
	if len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.PeerCertificates) == 0 {
		return nil
	}
	return tlsInfo.State.PeerCertificates[0]
}

// bearerToken extracts the token from an "authorization: Bearer <tok>" header.
func bearerToken(md metadata.MD) string {
	v := firstMD(md, "authorization")
	if v == "" {
		return ""
	}
	if len(v) >= 7 && strings.EqualFold(v[:7], "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return strings.TrimSpace(v)
}

// firstMD returns the first value for key, or "".
func firstMD(md metadata.MD, key string) string {
	vals := md.Get(key)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// remoteAddrFrom returns the caller's network address from the peer, or "".
func remoteAddrFrom(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		return p.Addr.String()
	}
	return ""
}

// newRequestID returns a random hex request identifier.
func newRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "req-unknown"
	}
	return hex.EncodeToString(b)
}
