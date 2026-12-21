package listenertls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync/atomic"
	"time"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/externalmtls"
)

// Conn carries the handshake's trust version through to request adapters.
// Simultaneous connections never share a binding, even with identical leaves.
type Conn struct {
	net.Conn
	snapshot      *externalmtls.Snapshot
	resumedChains [][]*x509.Certificate
	identityID    atomic.Int64
}

// Credentials adds chain evidence only for a verified TLS peer.
func (c *Conn) Credentials(in *core.CredentialInput, state *tls.ConnectionState) {
	if c == nil || c.snapshot == nil || in.PeerCert == nil || state == nil || len(state.VerifiedChains) == 0 {
		return
	}
	in.External = c.snapshot
	in.ExternalIdentityID = &c.identityID
	in.VerifiedChains = state.VerifiedChains
	if state.DidResume {
		in.VerifiedChains = c.resumedChains
	}
}

// AuditFailure observes certificate rejection before a request exists.
func (c *Conn) AuditFailure(svc *core.Service, err error) {
	if c.snapshot == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	svc.AuditTLSFailure(ctx, c.RemoteAddr().String(), err)
}

// bind runs inside GetConfigForClient. Nothing reads the evidence until the
// handshake completes.
func (c *Conn) bind(cfg *tls.Config, snapshot *externalmtls.Snapshot) *tls.Config {
	c.snapshot = snapshot
	if snapshot == nil {
		return cfg
	}
	// Tickets can carry previously verified chains across a reload. Rebuild
	// all paths, including any that would now make the issuer ambiguous.
	selected := cfg.Clone()
	selected.VerifyConnection = func(state tls.ConnectionState) error {
		if cfg.VerifyConnection != nil {
			if err := cfg.VerifyConnection(state); err != nil {
				return err
			}
		}
		if !state.DidResume || len(state.PeerCertificates) == 0 {
			return nil
		}
		intermediates := x509.NewCertPool()
		for _, ca := range state.PeerCertificates[1:] {
			intermediates.AddCert(ca)
		}
		chains, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			Roots: cfg.ClientCAs, Intermediates: intermediates,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		})
		if err != nil {
			return &tls.CertificateVerificationError{UnverifiedCertificates: state.PeerCertificates, Err: err}
		}
		c.resumedChains = chains
		return nil
	}
	return selected
}
