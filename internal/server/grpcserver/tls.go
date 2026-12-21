package grpcserver

import (
	"net"

	"google.golang.org/grpc/credentials"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/server/listenertls"
)

// Keep gRPC's TLS implementation, including ALPN checks and security level,
// and deliver the handshake's binding to unary and stream interceptors.
type serverCredentials struct {
	credentials.TransportCredentials
	svc *core.Service
}

type boundTLSInfo struct {
	credentials.TLSInfo
	conn *listenertls.Conn
}

func (s serverCredentials) Clone() credentials.TransportCredentials {
	return serverCredentials{s.TransportCredentials.Clone(), s.svc}
}

func (s serverCredentials) ServerHandshake(raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	bound := &listenertls.Conn{Conn: raw}
	conn, info, err := s.TransportCredentials.ServerHandshake(bound)
	if err != nil {
		bound.AuditFailure(s.svc, err)
		return nil, nil, err
	}
	if tlsInfo, ok := info.(credentials.TLSInfo); ok {
		info = boundTLSInfo{tlsInfo, bound}
	}
	return conn, info, nil
}
