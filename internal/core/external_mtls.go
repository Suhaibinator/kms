package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/externalmtls"
	"github.com/Suhaibinator/kms/internal/ratelimit"
)

// ExternalBinding belongs to a single TLS connection. A nonzero ID means the
// first successful authentication was durably audited. It never changes.
type ExternalBinding struct {
	first      sync.Mutex
	identityID atomic.Int64
}

// The handshake snapshot chooses the identity. The live snapshot only narrows
// access (for example when an operator adds a denial or removes a CA).
type externalTrust struct {
	mu              sync.RWMutex
	snapshot        *externalmtls.Snapshot
	lastReloadError string
	last            map[externalMapping]externalSuccess
	refusalsByIP    *ratelimit.Limiter
	refusalsTotal   *ratelimit.Limiter
}

type externalMapping struct{ anchor, uri, identity string }
type externalSuccess struct {
	unixMS int64
	serial string
}

// SetExternalMTLS replaces the live safety checks and prunes observations to
// the configured mappings, so repeated rotations cannot grow memory unbounded.
func (s *Service) SetExternalMTLS(snapshot *externalmtls.Snapshot) {
	if snapshot == nil {
		snapshot = externalmtls.Load("", nil)
	}
	status := snapshot.Status()
	s.external.mu.Lock()
	defer s.external.mu.Unlock()
	last := make(map[externalMapping]externalSuccess)
	for _, a := range status.Anchors {
		for _, m := range a.Mappings {
			key := externalMapping{a.Name, m.URI, m.Identity}
			last[key] = s.external.last[key]
		}
	}
	s.external.snapshot = snapshot
	s.external.lastReloadError = ""
	s.external.last = last
}

// SetExternalMTLSReloadError records a safe diagnostic for administrators
// without changing the active TLS configuration or its login observations.
func (s *Service) SetExternalMTLSReloadError(diagnostic string) {
	s.external.mu.Lock()
	defer s.external.mu.Unlock()
	s.external.lastReloadError = diagnostic
}

// ExternalMTLS returns the immutable current trust policy to the listeners.
func (s *Service) ExternalMTLS() *externalmtls.Snapshot {
	s.external.mu.RLock()
	defer s.external.mu.RUnlock()
	return s.external.snapshot
}

func (s *Service) recordExternalSuccess(p externalmtls.Proof) {
	key := externalMapping{p.Anchor, p.URI, p.Identity}
	s.external.mu.Lock()
	defer s.external.mu.Unlock()
	if _, ok := s.external.last[key]; ok {
		s.external.last[key] = externalSuccess{s.now().UnixMilli(), p.Serial}
	}
}

// ExternalMTLSStatus is admin-only. Observations are local to this process.
// The persistent audit log is authoritative across restarts.
func (s *Service) ExternalMTLSStatus(ctx context.Context, pr Principal) (externalmtls.Status, error) {
	if err := s.requireAdmin(ctx, pr, "posture.read", "external_mtls", ""); err != nil {
		return externalmtls.Status{}, err
	}
	s.external.mu.RLock()
	defer s.external.mu.RUnlock()
	out := s.external.snapshot.Status()
	out.LastReloadError = s.external.lastReloadError
	for _, a := range out.Anchors {
		for i, m := range a.Mappings {
			last := s.external.last[externalMapping{a.Name, m.URI, m.Identity}]
			a.Mappings[i].LastSuccessUnixMS = last.unixMS
			a.Mappings[i].LastSerial = last.serial
		}
	}
	return out, nil
}

// AuditExternalMTLSReload records the system operation without claiming a
// human actor for SIGHUP. The deployment history identifies the file editor.
func (s *Service) AuditExternalMTLSReload(ctx context.Context, status externalmtls.Status, trigger string) error {
	decision := "allow"
	var disabled []string
	for _, a := range status.Anchors {
		if a.Error != "" {
			disabled = append(disabled, a.Name)
		}
	}
	if status.Error != "" || len(disabled) > 0 {
		decision = "error"
	}
	// A rejected automatic update leaves every active profile untouched.
	retain := trigger == "watch" && decision == "error"
	if retain {
		disabled = nil
	}
	return s.auditRequiredStrict(ctx, domain.AuditEvent{
		EventType: "external_mtls.reload", ActorType: "system", Decision: decision,
		Metadata: encodeMeta(map[string]string{
			"source": "file", "trigger": trigger, "error": status.Error,
			"previous_revision": s.ExternalMTLS().Status().Revision,
			"revision":          status.Revision, "anchors": strconv.Itoa(len(status.Anchors)),
			"disabled_anchors": strings.Join(disabled, ","), "retained_previous": strconv.FormatBool(retain),
		}),
	})
}

func (s *Service) resolveExternal(ctx context.Context, in CredentialInput, p externalmtls.Proof, reason string) (Principal, error) {
	if reason != "" {
		// Failed verification can leave proof fields empty. Fill only bounded
		// identifying metadata for the refusal audit, never identity claims.
		p.Serial, p.Fingerprint, p.URI = certificateAuditFields(in.PeerCert)
	}
	pr := Principal{
		Method: domain.AuthMethodMTLS, Token: strings.TrimSpace(in.Token),
		RemoteAddr: in.RemoteAddr, UserAgent: in.UserAgent, RequestID: in.RequestID,
		Serial: p.Serial, Fingerprint: p.Fingerprint, external: &p,
	}
	if reason != "" {
		return Principal{}, s.rejectExternal(ctx, pr, reason)
	}
	pin := in.ExternalBinding
	if pin == nil {
		return Principal{}, s.rejectExternal(ctx, pr, "identity_changed")
	}
	// Concurrent first requests must wait for a committed success before
	// proceeding. Run the live checks after waiting. Once pinned, every
	// request still checks current access but needs no lock or audit write.
	if pin.identityID.Load() == 0 {
		pin.first.Lock()
		defer pin.first.Unlock()
	}
	pr.Identity, reason = s.checkExternal(ctx, pr)
	if reason != "" {
		return Principal{}, s.rejectExternal(ctx, pr, reason)
	}
	if id := pin.identityID.Load(); id != 0 {
		if id != pr.Identity.ID {
			return Principal{}, s.rejectExternal(ctx, pr, "identity_changed")
		}
		return pr, nil
	}
	if err := s.auditExternal(ctx, pr, "authenticated", true); err != nil {
		// auditRequiredStrict logs the failure. Keep the connection unbound
		// for a retry and return the same error as any other refusal.
		s.m().AuthFailure(AuthFailureMTLS)
		return Principal{}, domain.Errorf(domain.ErrUnauthenticated, "invalid credentials")
	}
	pin.identityID.Store(pr.Identity.ID)
	s.recordExternalSuccess(p)
	return pr, nil
}

// checkExternal is common to request admission and stream reauthorization.
// The caller supplies the original proof. Never look up a current URI mapping.
func (s *Service) checkExternal(ctx context.Context, pr Principal) (domain.Identity, string) {
	p := *pr.external
	if p.Serial != pr.Serial || p.Fingerprint != pr.Fingerprint {
		return domain.Identity{}, "certificate_mismatch"
	}
	if reason := s.ExternalMTLS().Check(p, s.now()); reason != "" {
		return domain.Identity{}, reason
	}
	id, err := s.store.GetIdentityForAuth(ctx, p.Identity)
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return domain.Identity{}, "identity_missing"
	case err != nil:
		return domain.Identity{}, "identity_unavailable"
	case id.Kind != domain.IdentityKindClient || !id.ExternalMTLS:
		return domain.Identity{}, "identity_ineligible"
	case id.Disabled:
		return domain.Identity{}, "identity_disabled"
	case id.ID <= 0 || id.Name != p.Identity:
		return domain.Identity{}, "identity_changed"
	}
	if pr.Token != "" {
		other, err := s.authenticateToken(ctx, pr.Token, pr.RemoteAddr, pr.UserAgent, false)
		if err != nil || other.ID != id.ID || other.Name != id.Name || other.Kind != id.Kind {
			return domain.Identity{}, "credential_mismatch"
		}
	}
	return id, ""
}

func (s *Service) reauthorizeExternal(ctx context.Context, pr Principal) error {
	id, reason := s.checkExternal(ctx, pr)
	if reason == "" && (pr.Identity.ID != id.ID || pr.Identity.Name != id.Name || pr.Identity.Kind != id.Kind) {
		reason = "identity_changed"
	}
	if reason != "" {
		return s.rejectExternal(ctx, pr, reason)
	}
	return nil
}

func (s *Service) rejectExternal(ctx context.Context, pr Principal, reason string) error {
	if reason == "credential_mismatch" {
		s.m().AuthFailure(AuthFailureCredentialMismatch)
	} else {
		s.m().AuthFailure(AuthFailureMTLS)
	}
	// A failed audit write is already logged and metered by auditRequiredStrict.
	// Deny even if no record could be written.
	if s.allowExternalRefusalAudit(pr.RemoteAddr) {
		_ = s.auditExternal(ctx, pr, reason, false)
	}
	return domain.Errorf(domain.ErrUnauthenticated, "invalid credentials")
}

// Share the failure budget across TLS handshakes, requests and streams.
// Ignore ephemeral ports, normalize mapped IPv4 and group unknown peers.
// All failures are still counted, including those without a durable row.
func (s *Service) allowExternalRefusalAudit(remote string) bool {
	var ip netip.Addr
	if peer, err := netip.ParseAddrPort(remote); err == nil {
		ip = peer.Addr()
	} else {
		ip, _ = netip.ParseAddr(remote)
	}
	if s.external.refusalsByIP.Allow(ip.WithZone("").Unmap().String()) && s.external.refusalsTotal.Allow("") {
		return true
	}
	s.m().RateLimited(LimiterExternalRefusalAudit)
	return false
}

func (s *Service) auditExternal(ctx context.Context, pr Principal, reason string, allowed bool) error {
	p := pr.external
	meta := map[string]string{
		"method": "mtls", "source": "external", "verified": strconv.FormatBool(reason != "unverified_chain"),
		"reason": reason, "anchor": p.Anchor, "revision": p.Revision, "uri": p.URI,
		"identity": p.Identity, "serial": p.Serial, "fingerprint": p.Fingerprint,
		"issuer_fingerprint": p.IssuerFingerprint, "root_fingerprint": p.RootFingerprint,
	}
	ev := domain.AuditEvent{
		EventType: "auth.failure", Decision: "deny", ActorType: "unknown",
		SourceIP: pr.RemoteAddr, UserAgent: pr.UserAgent, RequestID: pr.RequestID, Metadata: encodeMeta(meta),
	}
	if allowed {
		ev.EventType, ev.Decision = "auth.success", "allow"
		ev.ActorIdentity, ev.ActorType = pr.Identity.Name, pr.Identity.Kind
	}
	return s.auditRequiredStrict(ctx, ev)
}

// certificateAuditFields records bounded claims only. Never log an arbitrary
// URI (which could contain userinfo or query parameters), or raw PEM.
func certificateAuditFields(leaf *x509.Certificate) (serial, fingerprint, uri string) {
	fingerprint = CertFingerprint(leaf)
	if leaf.SerialNumber != nil && leaf.SerialNumber.BitLen() <= 160 {
		serial = CertSerial(leaf)
	}
	if len(leaf.URIs) == 1 && leaf.URIs[0] != nil {
		u := leaf.URIs[0]
		if (u.Scheme == "spiffe" || u.Scheme == "kms") && u.User == nil &&
			u.RawQuery == "" && u.Fragment == "" && u.Opaque == "" && len(u.String()) <= 2048 {
			uri = u.String()
		}
	}
	return serial, fingerprint, uri
}

// AuditTLSFailure handles certificate refusals before a transport can call
// ResolvePrincipal. Network errors (e.g. a TCP probe) have no credential to
// audit. Never attribute an unverified certificate to an identity or anchor.
func (s *Service) AuditTLSFailure(ctx context.Context, remote string, err error) {
	var failure *tls.CertificateVerificationError
	if !errors.As(err, &failure) {
		return
	}
	s.m().AuthFailure(AuthFailureMTLS)
	if !s.allowExternalRefusalAudit(remote) {
		return
	}
	meta := map[string]string{
		"method": "mtls", "source": "tls", "verified": "false",
		"reason": "certificate_verification_failed", "identity": "", "anchor": "",
		"uri": "", "serial": "", "fingerprint": "",
	}
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	switch {
	case errors.As(failure.Err, &unknown):
		meta["reason"] = "untrusted_ca"
	case errors.As(failure.Err, &invalid):
		switch invalid.Reason {
		case x509.Expired:
			meta["reason"] = "outside_validity"
		case x509.IncompatibleUsage:
			meta["reason"] = "incompatible_usage"
		}
	}
	if certs := failure.UnverifiedCertificates; len(certs) != 0 && certs[0] != nil {
		meta["serial"], meta["fingerprint"], meta["uri"] = certificateAuditFields(certs[0])
	}
	_ = s.auditRequiredStrict(ctx, domain.AuditEvent{
		EventType: "auth.failure", Decision: "deny", ActorType: "unknown",
		RequestID: rand.Text(), SourceIP: remote, Metadata: encodeMeta(meta),
	})
}
