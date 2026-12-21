package cli

import (
	"context"
	"crypto/tls"

	"go.uber.org/zap"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/externalmtls"
)

// prepareExternal runs after the base TLS configuration validates and before
// publication. Errors here disable the affected profiles; retaining stale
// grants on a broken trust file would make revocation unreliable.
func prepareExternal(ctx context.Context, log *zap.Logger, svc *core.Service, derived *tls.Config, legacySize int, path string) *externalmtls.Snapshot {
	builtin, err := svc.CACertificate()
	var snapshot *externalmtls.Snapshot
	if err != nil {
		snapshot = externalmtls.Disabled("built-in CA unavailable")
	} else {
		snapshot = externalmtls.Load(path, builtin)
	}
	pool := derived.ClientCAs.Clone()
	size := legacySize + snapshot.AddRoots(pool)
	if builtin != nil {
		size += 2 + len(builtin.RawSubject)
	}
	// TLS certificate_authorities uses a 16-bit length. Reserve room for
	// the other CertificateRequest extensions so a large external bundle
	// cannot prevent built-in clients or browsers from connecting.
	if size > 60*1024 {
		snapshot = externalmtls.Disabled("client CA names exceed the TLS advertisement budget")
		pool = derived.ClientCAs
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
