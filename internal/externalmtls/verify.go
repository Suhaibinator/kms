package externalmtls

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Proof records the verified path and mapping for a single TLS connection.
// Only a successful Verify result may be retained as a credential.
type Proof struct {
	Anchor, URI, Identity              string
	Serial, Fingerprint                string
	IssuerFingerprint, RootFingerprint string
	Revision                           string
	NotAfter                           time.Time // earliest expiry in the bound path
	notBefore                          time.Time
	lifetime                           time.Duration // whole leaf lifetime, including any backdating
	otherIssuers                       []string
}

// Verify classifies TLS-verified paths, then maps the leaf using the profile
// that owns their trust anchor. The bool distinguishes a known external CA
// (even a rejected one) from the built-in CA or legacy transport-only roots.
// A nonempty reason rejects an external credential. Use the proof fields for
// audit only in that case. The caller must never pass unverified peer chains.
func (s *Snapshot) Verify(chains [][]*x509.Certificate, now time.Time) (Proof, bool, string) {
	if s == nil || len(s.byRoot) == 0 {
		return Proof{}, false, ""
	}
	var p Proof
	var owner *profile
	var leaf *x509.Certificate
	ambiguous := false
	for _, path := range chains {
		if len(path) == 0 || path[len(path)-1] == nil {
			ambiguous = true
			continue
		}
		root := fingerprint(path[len(path)-1].Raw)
		prof := s.byRoot[root]
		if prof == nil {
			ambiguous = true
			continue
		}
		if len(path) < 2 || slices.Contains(path, nil) {
			return Proof{Revision: s.status.Revision}, true, "invalid_chain"
		}
		issuer := fingerprint(path[1].Raw)
		if owner != nil {
			if owner != prof || !leaf.Equal(path[0]) {
				ambiguous = true
			} else if issuer != p.IssuerFingerprint {
				// Cross-signing may supply multiple paths within a profile.
				// Never let path ordering defeat an issuer+serial denial.
				p.otherIssuers = append(p.otherIssuers, issuer)
			}
			continue
		}
		owner, leaf = prof, path[0]
		p.Anchor, p.Revision = prof.name, s.status.Revision
		p.RootFingerprint, p.IssuerFingerprint = root, issuer
		p.Fingerprint = fingerprint(leaf.Raw)
		p.notBefore, p.NotAfter = leaf.NotBefore, leaf.NotAfter
		for _, cert := range path[1:] {
			if cert.NotAfter.Before(p.NotAfter) {
				p.NotAfter = cert.NotAfter
			}
			if cert.NotBefore.After(p.notBefore) {
				p.notBefore = cert.NotBefore
			}
		}
	}
	if owner == nil {
		return Proof{}, false, ""
	}
	if leaf.SerialNumber != nil && leaf.SerialNumber.Sign() > 0 && leaf.SerialNumber.BitLen() <= 160 {
		p.Serial = leaf.SerialNumber.Text(16)
	}
	p.URI = workloadURI(leaf)
	if ambiguous {
		p.Anchor, p.RootFingerprint, p.IssuerFingerprint = "", "", ""
		return p, true, "ambiguous_anchor"
	}
	if owner.disabled {
		return p, true, "anchor_disabled"
	}
	if p.Serial == "" {
		return p, true, "invalid_serial"
	}
	if p.URI == "" {
		return p, true, "invalid_uri"
	}
	p.Identity = owner.identities[p.URI]
	if leaf.IsCA || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		(leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return p, true, "invalid_leaf"
	}
	// x509.Verify accepts missing EKU or Any. Workload authentication
	// specifically requires clientAuth, including for dual-purpose leaves.
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return p, true, "missing_client_auth"
	}
	if p.Identity == "" {
		return p, true, "no_mapping"
	}
	p.lifetime = leaf.NotAfter.Sub(leaf.NotBefore)
	reason := s.Check(p, now)
	if reason != "" {
		// Leave audit metadata intact, but a refusal is never a reusable proof.
		p.lifetime = 0
	}
	return p, true, reason
}

// Check applies live safety limits to a successful proof without remapping it.
// An operator must use an explicit denial to revoke an existing mapping now.
func (s *Snapshot) Check(p Proof, now time.Time) string {
	if s == nil {
		return "anchor_disabled"
	}
	owner := s.byRoot[p.RootFingerprint]
	if owner == nil || owner.disabled || owner.name != p.Anchor {
		return "anchor_disabled"
	}
	if p.Identity == "" || p.Fingerprint == "" || p.URI == "" || p.Serial == "" ||
		p.IssuerFingerprint == "" || p.lifetime <= 0 {
		return "invalid_proof"
	}
	if now.Before(p.notBefore) {
		return "not_yet_valid"
	}
	if !now.Before(p.NotAfter) {
		return "expired"
	}
	if owner.maxLifetime > 0 && p.lifetime > owner.maxLifetime {
		return "lifetime_exceeded"
	}
	if owner.denyFingerprint[p.Fingerprint] || owner.denyURI[p.URI] ||
		owner.denySerial[issuerSerial{p.IssuerFingerprint, p.Serial}] {
		return "denied"
	}
	for _, issuer := range p.otherIssuers {
		if owner.denySerial[issuerSerial{issuer, p.Serial}] {
			return "denied"
		}
	}
	return ""
}

func validURI(uri string) bool {
	if len(uri) > 2048 {
		return false
	}
	id, err := spiffeid.FromString(uri)
	return err == nil && id.Path() != "" && len(id.TrustDomain().Name()) <= 255
}

// net/url normalizes the scheme and drops a trailing '#'. Check the original
// URI SAN bytes so the certificate and operator rule must agree exactly.
func workloadURI(cert *x509.Certificate) string {
	if len(cert.URIs) != 1 || cert.URIs[0] == nil {
		return ""
	}
	uri := cert.URIs[0].String()
	if !validURI(uri) {
		return ""
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var names []asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &names); err != nil || len(rest) != 0 {
			return ""
		}
		for _, name := range names {
			if name.Class == asn1.ClassContextSpecific && name.Tag == 6 && !name.IsCompound && bytes.Equal(name.Bytes, []byte(uri)) {
				return uri
			}
		}
	}
	return ""
}
