package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"

	"go.uber.org/zap"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/externalmtls"
	"github.com/Suhaibinator/kms/internal/server/listenertls"
)

// serveTLS keeps the last accepted keypair, built-in and legacy client CAs
// separate from the external CA pool. Only the serve loop accesses this
// state. Both listeners read the atomically published Reloadable instead.
type serveTLS struct {
	*listenertls.Reloadable
	base       *tls.Config
	legacySize int
}

func newServeTLS(ctx context.Context, log *zap.Logger, svc *core.Service, base *tls.Config, legacySize int, path string) *serveTLS {
	h := &serveTLS{Reloadable: listenertls.NewReloadable(base), base: base, legacySize: legacySize}
	if base != nil && path != "" {
		h.reloadExternal(ctx, log, svc, path)
	}
	return h
}

func (h *serveTLS) reloadExternal(ctx context.Context, log *zap.Logger, svc *core.Service, path string) *externalmtls.Snapshot {
	// Always start from the immutable base, even if its files on disk are
	// gone. Cloning the active listener config would retain withdrawn CAs.
	derived := h.base.Clone()
	snapshot := prepareExternal(ctx, log, svc, derived, h.legacySize, path)
	h.SwapExternal(derived, snapshot, svc)
	return snapshot
}

// loadExternalTrust shares the TLS name budget between offline validation
// and the live listeners. Only the server has the built-in CA.
func loadExternalTrust(path string, builtin *x509.Certificate, base *x509.CertPool, legacySize int) (*externalmtls.Snapshot, *x509.CertPool) {
	snapshot := externalmtls.Load(path, builtin)
	pool := base.Clone()
	size := legacySize + snapshot.AddRoots(pool)
	if builtin != nil {
		size += 2 + len(builtin.RawSubject)
	}
	// TLS certificate_authorities uses a 16-bit length. Reserve room for
	// the other CertificateRequest extensions so a large external bundle
	// cannot prevent built-in clients or browsers from connecting.
	if size > 60*1024 {
		snapshot = externalmtls.Disabled("client CA names exceed the TLS advertisement budget")
		pool = base
	}
	return snapshot, pool
}

// prepareExternal runs after the base TLS configuration validates and before
// publication. Errors here disable the affected profiles; retaining stale
// grants on a broken trust file would make revocation unreliable.
func prepareExternal(ctx context.Context, log *zap.Logger, svc *core.Service, derived *tls.Config, legacySize int, path string) *externalmtls.Snapshot {
	builtin, err := svc.CACertificate()
	var snapshot *externalmtls.Snapshot
	pool := derived.ClientCAs
	if err != nil {
		snapshot = externalmtls.Disabled("built-in CA unavailable")
	} else {
		snapshot, pool = loadExternalTrust(path, builtin, pool, legacySize)
	}
	status := snapshot.Status()
	if err := snapshot.Err(); err != nil {
		log.Error("external mTLS configuration error", zap.Error(err))
	}
	if err := svc.AuditExternalMTLSReload(ctx, status); err != nil {
		log.Error("external mTLS disabled because the trust change could not be audited", zap.Error(err))
		snapshot = externalmtls.Disabled("trust change audit unavailable")
	} else {
		derived.ClientCAs = pool
		log.Info("external mTLS configuration loaded", zap.String("revision", status.Revision),
			zap.Int("anchors", len(status.Anchors)), zap.Bool("degraded", status.Error != ""))
	}
	return snapshot
}
