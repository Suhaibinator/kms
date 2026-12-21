package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"

	"go.uber.org/zap"

	"github.com/Suhaibinator/kms/internal/config"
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
	watcher    *externalmtls.Watcher
	lastRead   *trustRead
}

// A rejected update is also a completed read. Repeated notifications and
// periodic checks must not generate audit rows for unchanged bytes.
type trustRead struct{ revision, diagnostic string }

func newServeTLS(ctx context.Context, log *zap.Logger, svc *core.Service, base *tls.Config, legacySize int, security config.SecurityConfig) *serveTLS {
	h := &serveTLS{Reloadable: listenertls.NewReloadable(base), base: base, legacySize: legacySize}
	if base != nil && security.ExternalMTLSFile != "" {
		h.configureWatch(log, security)
		h.reloadExternal(ctx, log, svc, security.ExternalMTLSFile, "startup", nil)
	}
	return h
}

func (h *serveTLS) configureWatch(log *zap.Logger, security config.SecurityConfig) {
	if !security.ExternalMTLSWatch || security.ExternalMTLSFile == "" {
		h.stopWatching()
	} else if h.watcher == nil {
		h.watcher = externalmtls.NewWatcher(log)
	}
}

func (h *serveTLS) stopWatching() {
	h.watcher.Close()
	h.watcher = nil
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
		snapshot = snapshot.Disabled("client CA names exceed the TLS advertisement budget")
		pool = base
	}
	return snapshot, pool
}

// reloadExternal is serialized by the serve loop. Startup and explicit
// SIGHUP install the validated subset, disabling invalid profiles. An
// automatic refresh is all-or-nothing, including its required audit write.
func (h *serveTLS) reloadExternal(ctx context.Context, log *zap.Logger, svc *core.Service, path, trigger string, rep reloadReporter) *externalmtls.Snapshot {
	automatic := trigger == "watch"
	// Start with the last accepted serving keypair and non-external CAs.
	// Cloning the current listener pool would retain withdrawn roots.
	base := h.base.ClientCAs
	builtin, err := svc.CACertificate()
	read := func() (*externalmtls.Snapshot, *x509.CertPool) {
		if err != nil {
			return externalmtls.Disabled("built-in CA unavailable"), base
		}
		return loadExternalTrust(path, builtin, base, h.legacySize)
	}
	snapshot, pool := read()
	h.watcher.Update(path, snapshot)
	status := snapshot.Status()
	candidate := trustRead{status.Revision, status.Error}
	if automatic && h.lastRead != nil && *h.lastRead == candidate {
		return svc.ExternalMTLS()
	}
	if automatic && status.Error == "" {
		// A projected volume can switch generations between reading the
		// document and a referenced bundle. Confirm the whole set before
		// publishing. An unstable read will retry on the next wake-up.
		confirm, _ := read()
		if other := confirm.Status(); other.Revision != status.Revision || other.Error != "" {
			status.Error = "external trust files changed during validation"
			candidate.diagnostic = status.Error
		}
	}
	h.lastRead = &candidate
	if err := svc.AuditExternalMTLSReload(ctx, status, trigger); err != nil {
		// Retry even when the files are unchanged after audit recovery.
		h.lastRead = nil
		status.Error = "trust change audit unavailable"
		snapshot = snapshot.Disabled(status.Error)
		pool = base
	}
	if automatic && status.Error != "" {
		svc.SetExternalMTLSReloadError(status.Error)
		log.Error("external mTLS update rejected, keeping active trust",
			zap.String("candidate_revision", status.Revision), zap.String("error", status.Error))
		if rep != nil {
			rep.ReloadResult(reloadRejected)
		}
		return svc.ExternalMTLS()
	}
	derived := h.base.Clone()
	derived.ClientCAs = pool
	h.SwapExternal(derived, snapshot, svc)
	if status.Error != "" {
		log.Error("external mTLS configuration error", zap.String("error", status.Error))
	}
	log.Info("external mTLS configuration loaded", zap.String("trigger", trigger), zap.String("revision", status.Revision),
		zap.Int("anchors", len(status.Anchors)), zap.Bool("degraded", status.Error != ""))
	if rep != nil {
		rep.ReloadResult(reloadApplied)
	}
	return snapshot
}
