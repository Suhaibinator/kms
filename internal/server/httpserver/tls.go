package httpserver

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/server/listenertls"
)

// ServeTLS preserves net/http's concurrent handshakes, timeouts and ALPN
// negotiation. Its HandshakeContext hook lets us audit TLS certificate
// failures even when no HTTP request ever reaches the router.
func ServeTLS(srv *http.Server, svc *core.Service, listener net.Listener) error {
	return srv.Serve(&tlsListener{Listener: listener, config: srv.TLSConfig, svc: svc})
}

type tlsListener struct {
	net.Listener
	config *tls.Config
	svc    *core.Service
}

func (l *tlsListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	bound := &listenertls.Conn{Conn: raw}
	return &httpTLSConn{Conn: tls.Server(bound, l.config), bound: bound, svc: l.svc}, nil
}

type httpTLSConn struct {
	*tls.Conn
	bound *listenertls.Conn
	svc   *core.Service
}

func (c *httpTLSConn) HandshakeContext(ctx context.Context) error {
	err := c.Conn.HandshakeContext(ctx)
	if err != nil {
		c.bound.AuditFailure(c.svc, err)
	}
	return err
}

type bindingKey struct{}

func withTLSBinding(ctx context.Context, conn net.Conn) context.Context {
	if c, ok := conn.(*httpTLSConn); ok {
		return context.WithValue(ctx, bindingKey{}, c.bound)
	}
	return ctx
}

func credentialsForRequest(r *http.Request, ip, token string) core.CredentialInput {
	in := core.CredentialInput{
		Token:      token,
		PeerCert:   peerCertFromRequest(r),
		RemoteAddr: ip,
		UserAgent:  r.UserAgent(),
		RequestID:  requestIDFrom(r.Context()),
	}
	bound, _ := r.Context().Value(bindingKey{}).(*listenertls.Conn)
	bound.Credentials(&in, r.TLS)
	return in
}
