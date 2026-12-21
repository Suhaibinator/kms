package listenertls

import (
	"crypto/tls"
	"sync"

	"github.com/Suhaibinator/kms/internal/core"
	"github.com/Suhaibinator/kms/internal/externalmtls"
)

// Reloadable holds the derived listener configuration and lets it be replaced
// while the listeners keep running. Each listener is handed an outer
// *tls.Config that carries no key material itself: its GetConfigForClient
// returns the current per-listener slot, so a Swap takes effect on the very
// next handshake without touching the listener, the *http.Server, or the
// gRPC credentials.
//
// GetConfigForClient rather than GetCertificate because the config it returns
// governs Certificates, ClientCAs and ClientAuth for that handshake: the server
// key pair and the client-CA pool swap under one lock, and the derived
// VerifyClientCertIfGiven policy travels with them. A custom
// VerifyPeerCertificate would not do: the transports require the
// stdlib-populated VerifiedChains that only the config's own ClientCAs
// produce.
//
// Select one slot and its mapping snapshot together. Existing connections
// retain their own version even if the first request follows a reload.
type Reloadable struct {
	mu       sync.RWMutex
	derived  *tls.Config
	external *externalmtls.Snapshot
	slots    []*slot
}

// slot is one listener's view: the derived config plus that listener's ALPN
// protocols, replaced atomically on Swap.
type slot struct {
	protos []string
	cfg    *tls.Config
}

// NewReloadable wraps the derived config (from Build). A nil derived config
// means TLS is off and yields a nil *Reloadable, on which Listener returns nil
// so callers can pass it straight to a plaintext listener.
func NewReloadable(derived *tls.Config) *Reloadable {
	if derived == nil {
		return nil
	}
	return &Reloadable{derived: derived}
}

// Listener returns the outer config for one listener, negotiating exactly the
// given ALPN protocols. It is safe to call before or after Swap; every slot
// it creates follows subsequent swaps.
func (r *Reloadable) Listener(nextProtos ...string) *tls.Config {
	if r == nil {
		return nil
	}
	s := &slot{protos: append([]string(nil), nextProtos...)}
	r.mu.Lock()
	s.cfg = slotConfig(r.derived, s.protos)
	r.slots = append(r.slots, s)
	r.mu.Unlock()
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: append([]string(nil), nextProtos...),
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			r.mu.RLock()
			cfg, snapshot := s.cfg, r.external
			r.mu.RUnlock()
			if c, ok := hello.Conn.(*Conn); ok {
				cfg = c.bind(cfg, snapshot)
			}
			return cfg, nil
		},
	}
}

// Swap installs derived for every listener. Handshakes in flight finish with
// the config they started with; the next one sees the new material.
func (r *Reloadable) Swap(derived *tls.Config) {
	r.SwapExternal(derived, nil, nil)
}

// SwapExternal publishes TLS material and the mappings that own its CA
// roots in a single critical section across both listeners.
func (r *Reloadable) SwapExternal(derived *tls.Config, external *externalmtls.Snapshot, svc *core.Service) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// An admin who observes the new revision must be able to open a
	// connection using it immediately. No handshakes can pick the previous
	// configuration once the live status advances.
	if svc != nil {
		svc.SetExternalMTLS(external)
	}
	r.derived, r.external = derived, external
	for _, s := range r.slots {
		s.cfg = slotConfig(derived, s.protos)
	}
}

// Current returns the derived config currently served to new handshakes.
func (r *Reloadable) Current() *tls.Config {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.derived
}

func slotConfig(derived *tls.Config, protos []string) *tls.Config {
	cfg := derived.Clone()
	cfg.NextProtos = append([]string(nil), protos...)
	return cfg
}
