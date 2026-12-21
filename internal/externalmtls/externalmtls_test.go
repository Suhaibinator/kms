package externalmtls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	workload  = "spiffe://example.org/ns/billing/sa/api"
	anchor    = "  - name: prod\n    roots_file: prod.pem\n    max_lifetime: 1h\n    mappings:\n      - uri: " + workload + "\n        identity: billing-api\n"
	trustFile = "anchors:\n" + anchor
)

var now = time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)

type issuer struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newKey(t *testing.T, algorithm string) crypto.Signer {
	t.Helper()
	var key crypto.Signer
	var err error
	switch algorithm {
	case "RSA":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ECDSA":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func sign(t *testing.T, signer issuer, template *x509.Certificate, key crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, signer.cert, key.Public(), signer.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func newCA(t *testing.T, name, algorithm string, parent *issuer) issuer {
	t.Helper()
	ca := issuer{key: newKey(t, algorithm), cert: &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: name},
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(24 * time.Hour),
	}}
	if parent == nil {
		parent = &ca
	}
	ca.cert = sign(t, *parent, ca.cert, ca.key)
	return ca
}

func leafTemplate() *x509.Certificate {
	u, _ := url.Parse(workload)
	return &x509.Certificate{
		SerialNumber: big.NewInt(0xab), URIs: []*url.URL{u},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(59 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
}

func certPEM(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func load(t *testing.T, dir, content string) *Snapshot {
	t.Helper()
	s := Load(write(t, dir, "trust.yaml", content), nil)
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return s
}

func verify(t *testing.T, s *Snapshot, leaf *x509.Certificate, intermediates ...*x509.Certificate) Proof {
	t.Helper()
	roots, peers := x509.NewCertPool(), x509.NewCertPool()
	s.AddRoots(roots)
	for _, cert := range intermediates {
		peers.AddCert(cert)
	}
	paths, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: peers, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	p, ext, reason := s.Verify(paths, now)
	if !ext || reason != "" {
		t.Fatalf("Verify = %#v, %v, %q", p, ext, reason)
	}
	return p
}

func TestVerifiedWorkloads(t *testing.T) {
	for _, alg := range []string{"ECDSA", "RSA", "Ed25519"} {
		t.Run(alg, func(t *testing.T) {
			dir := t.TempDir()
			root := newCA(t, "root", alg, nil)
			mid := newCA(t, "intermediate", alg, &root)
			template := leafTemplate()
			template.DNSNames = []string{"ignored.example.org"}
			template.ExtKeyUsage = append(template.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
			leaf := sign(t, mid, template, newKey(t, alg))
			write(t, dir, "prod.pem", certPEM(root.cert))
			s := load(t, dir, trustFile)
			p := verify(t, s, leaf, mid.cert)
			if p.Anchor != "prod" || p.Identity != "billing-api" || p.URI != workload || p.Fingerprint != fingerprint(leaf.Raw) ||
				p.Serial != "ab" || p.RootFingerprint != fingerprint(root.cert.Raw) || p.IssuerFingerprint != fingerprint(mid.cert.Raw) ||
				len(p.Revision) != 64 || p.Revision != s.Status().Revision {
				t.Fatalf("unexpected proof: %#v", p)
			}
			status := s.Status()
			status.Anchors[0].Name = "changed"
			status.Anchors[0].Mappings[0].Identity = "changed"
			got := s.Status().Anchors[0]
			if got.Name != "prod" || got.Mappings[0].Identity != "billing-api" {
				t.Fatalf("status aliases active data: %#v", got)
			}
			if s.Check(p, leaf.NotAfter) != "expired" || s.Check(p, leaf.NotBefore.Add(-time.Second)) != "not_yet_valid" {
				t.Fatal("incorrect validity boundary")
			}
			write(t, dir, "prod.pem", certPEM(mid.cert))
			if Load(filepath.Join(dir, "trust.yaml"), nil).Err() == nil {
				t.Fatal("intermediate trusted without opt-in")
			}
			direct := load(t, dir, trustFile+"    allow_intermediate_anchors: true\n")
			if verify(t, direct, leaf).RootFingerprint != p.IssuerFingerprint {
				t.Fatal("explicit intermediate trust did not work")
			}
		})
	}
}

func TestLeafRequirements(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t, "root", "ECDSA", nil)
	key := newKey(t, "ECDSA")
	write(t, dir, "prod.pem", certPEM(ca.cert))
	s := load(t, dir, trustFile)
	rawURI := func(uri string) func(*x509.Certificate) {
		return func(leaf *x509.Certificate) {
			der, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(uri)}})
			if err != nil {
				t.Fatal(err)
			}
			leaf.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: der}}
		}
	}
	for _, tc := range []struct {
		name, reason string
		edit         func(*x509.Certificate)
	}{
		{"no EKU", "missing_client_auth", func(l *x509.Certificate) { l.ExtKeyUsage = nil }},
		{"Any alone", "missing_client_auth", func(l *x509.Certificate) { l.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }},
		{"server only", "missing_client_auth", func(l *x509.Certificate) { l.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }},
		{"CA", "invalid_leaf", func(l *x509.Certificate) { l.BasicConstraintsValid = true; l.IsCA = true }},
		{"sign CA", "invalid_leaf", func(l *x509.Certificate) { l.KeyUsage |= x509.KeyUsageCertSign }},
		{"sign CRL", "invalid_leaf", func(l *x509.Certificate) { l.KeyUsage |= x509.KeyUsageCRLSign }},
		{"no signing", "invalid_leaf", func(l *x509.Certificate) { l.KeyUsage = x509.KeyUsageKeyEncipherment }},
		{"no URI", "invalid_uri", func(l *x509.Certificate) { l.URIs = nil; l.Subject.CommonName = "billing-api" }},
		{"multiple URIs", "invalid_uri", func(l *x509.Certificate) { l.URIs = append(l.URIs, l.URIs[0]) }},
		{"mixed KMS URI", "invalid_uri", func(l *x509.Certificate) { u, _ := url.Parse("kms://identity/admin"); l.URIs = append(l.URIs, u) }},
		{"reserved", "invalid_uri", rawURI("kms://identity/admin")},
		{"mixed case scheme", "invalid_uri", rawURI("SPIFFE://example.org/ns/billing/sa/api")},
		{"empty fragment", "invalid_uri", rawURI(workload + "#")},
		{"encoded", "invalid_uri", rawURI(workload + "%2Fapi")},
		{"relative", "invalid_uri", rawURI(workload + "/../foo")},
		{"unexpected query", "invalid_uri", rawURI(workload + "?x")},
		{"trust domain only", "invalid_uri", rawURI("spiffe://example.org")},
		{"case sensitive", "no_mapping", rawURI("spiffe://example.org/ns/billing/sa/API")},
		{"backdating", "lifetime_exceeded", func(l *x509.Certificate) { l.NotBefore = l.NotBefore.Add(-time.Second) }},
		{"expired", "expired", func(l *x509.Certificate) { l.NotBefore = now.Add(-time.Hour); l.NotAfter = now }},
		{"future", "not_yet_valid", func(l *x509.Certificate) { l.NotBefore = now.Add(time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := leafTemplate()
			tc.edit(template)
			leaf := sign(t, ca, template, key)
			p, ext, reason := s.Verify([][]*x509.Certificate{{leaf, ca.cert}}, now)
			if !ext || reason != tc.reason || p.Serial != "ab" || p.Anchor != "prod" || (tc.reason == "invalid_uri" && p.URI != "") {
				t.Fatalf("Verify = %#v %v %s, want %s", p, ext, reason, tc.reason)
			}
		})
	}
}

func TestReloadRevocationAndIsolation(t *testing.T) {
	dir := t.TempDir()
	a, b := newCA(t, "root-a", "Ed25519", nil), newCA(t, "root-b", "Ed25519", nil)
	key := newKey(t, "ECDSA")
	leafA, leafB := sign(t, a, leafTemplate(), key), sign(t, b, leafTemplate(), key)
	write(t, dir, "prod.pem", certPEM(a.cert))
	s := load(t, dir, trustFile)
	p := verify(t, s, leafA)
	if _, ext, _ := s.Verify([][]*x509.Certificate{{leafB, b.cert}}, now); ext {
		t.Fatal("unconfigured profile treated as external")
	}
	remapped := load(t, dir, strings.ReplaceAll(trustFile, "billing-api", "other"))
	if got := verify(t, remapped, leafA); got.Identity != "other" || got.Revision == p.Revision || remapped.Check(p, now) != "" {
		t.Fatal("mapping changes must apply only to new connections")
	}
	if load(t, dir, strings.ReplaceAll(trustFile, "1h", "59m")).Check(p, now) != "lifetime_exceeded" {
		t.Fatal("lowered lifetime limit ignored")
	}
	// Both authorities issue the same serial and name. Serial denials are
	// scoped to the immediate issuer even during a root rotation.
	write(t, dir, "prod.pem", certPEM(a.cert)+certPEM(b.cert))
	both := load(t, dir, trustFile)
	q := verify(t, both, leafB)
	if q.Revision == p.Revision || both.Check(p, now) != "" || both.Check(q, now) != "" {
		t.Fatal("bundle content change should rotate revision while preserving trust")
	}
	for _, tc := range []struct {
		rule     string
		denyBoth bool
	}{
		{"uris: [" + workload + "]", true},
		{"fingerprints: [" + p.Fingerprint + "]", false},
		{fmt.Sprintf("serials: [{issuer_fingerprint: %s, serial: '00AB'}]", p.IssuerFingerprint), false},
	} {
		denied := load(t, dir, trustFile+"    deny:\n      "+tc.rule+"\n")
		if denied.Check(p, now) != "denied" || (denied.Check(q, now) == "denied") != tc.denyBoth {
			t.Fatalf("incorrect live denial for %s", tc.rule)
		}
		if _, ext, reason := denied.Verify([][]*x509.Certificate{{leafA, a.cert}}, now); !ext || reason != "denied" {
			t.Fatalf("ignored denial on a new connection: %v %q", ext, reason)
		}
	}
	write(t, dir, "prod.pem", certPEM(b.cert))
	if retired := load(t, dir, trustFile); retired.Check(p, now) != "anchor_disabled" || retired.Check(q, now) != "" {
		t.Fatal("retired root still eligible")
	}
	write(t, dir, "other.pem", certPEM(a.cert))
	other := strings.NewReplacer("prod", "other", "billing-api", "other-api").Replace(anchor)
	isolated := load(t, dir, trustFile+other)
	if verify(t, isolated, leafA).Identity != "other-api" || verify(t, isolated, leafB).Identity != "billing-api" || isolated.Check(p, now) == "" {
		t.Fatal("CA names or rules leaked between profiles")
	}
	if _, ext, reason := isolated.Verify([][]*x509.Certificate{{leafA, a.cert}, {leafA, b.cert}}, now); !ext || reason != "ambiguous_anchor" {
		t.Fatal("ambiguous ownership must be refused")
	}
}

func TestInvalidAnchors(t *testing.T) {
	dir := t.TempDir()
	a, b := newCA(t, "a", "Ed25519", nil), newCA(t, "b", "Ed25519", nil)
	leaf := sign(t, b, leafTemplate(), newKey(t, "Ed25519"))
	write(t, dir, "prod.pem", certPEM(a.cert))
	write(t, dir, "other.pem", certPEM(b.cert))
	other := strings.ReplaceAll(anchor, "prod", "other")
	for _, bad := range []string{
		strings.ReplaceAll(anchor, "1h", "0s"),
		strings.ReplaceAll(anchor, "1h", "''"),
		strings.ReplaceAll(anchor, "1h", "-1h"),
		strings.ReplaceAll(anchor, "prod.pem", "absent.pem"),
		strings.ReplaceAll(anchor, "billing-api", "'@invalid'"),
		strings.ReplaceAll(anchor, workload, "kms://identity/admin"),
		anchor + "      - uri: " + workload + "\n        identity: alternate\n",
		anchor + "    unknown: secret-content\n",
		anchor + "    max_lifetime: 9h\n",
		anchor + "    deny: {uris: [bad]}\n",
		anchor + "    deny: {fingerprints: [secret-content]}\n",
		anchor + "    deny: {serials: [{serial: ab}]}\n",
		anchor + "    deny: {serials: [{serial: xyz, issuer_fingerprint: " + fingerprint(a.cert.Raw) + "}]}\n",
		anchor + "    deny: null\n",
	} {
		s := Load(write(t, dir, "trust.yaml", "anchors:\n"+bad+other), nil)
		status := s.Status()
		if s.Err() == nil || strings.Contains(s.Err().Error(), "secret-content") || len(status.Anchors) != 2 ||
			status.Anchors[0].Error == "" || status.Anchors[1].Error != "" || status.Anchors[0].Mappings == nil {
			t.Fatalf("expected one invalid anchor: %s\n%#v", bad, status)
		}
		if p := verify(t, s, leaf); p.Anchor != "other" {
			t.Fatal("valid profile not isolated")
		}
	}
	for _, bad := range []string{"", "anchors: [", trustFile + "---\nanchors: []", trustFile + anchor,
		trustFile + "not_a_field: true", trustFile + strings.ReplaceAll(other, "other.pem", "prod.pem")} {
		s := Load(write(t, dir, "trust.yaml", bad), nil)
		if s.Err() == nil || len(s.roots) != 0 {
			t.Fatalf("accepted invalid document: %s", bad)
		}
	}
	// A configuration trying to trust the built-in CA must never claim its
	// verified chains for the external path, even if the profile is invalid.
	for _, data := range []string{trustFile, trustFile + "    max_lifetime: 0s\n"} {
		s := Load(write(t, dir, "trust.yaml", data+other), a.cert)
		if s.Err() == nil || len(s.Status().Anchors) != 2 || s.Status().Anchors[0].Error == "" {
			t.Fatal("built-in CA accepted as external")
		}
		builtin := sign(t, a, leafTemplate(), newKey(t, "Ed25519"))
		if _, external, _ := s.Verify([][]*x509.Certificate{{builtin, a.cert}}, now); external {
			t.Fatal("external configuration intercepted a built-in chain")
		}
		verify(t, s, leaf)
	}
	write(t, dir, "trust.yaml", trustFile)
	for _, bundle := range []string{"", certPEM(leaf), "bad\n" + certPEM(a.cert), certPEM(a.cert) + "trailing junk", certPEM(a.cert) + certPEM(a.cert),
		"-----BEGIN CERTIFICATE-----\npartial\n" + certPEM(a.cert), "-----BEGIN CERTIFICATE-----\n@\n-----END CERTIFICATE-----\n" + certPEM(a.cert)} {
		write(t, dir, "prod.pem", bundle)
		if s := Load(filepath.Join(dir, "trust.yaml"), nil); s.Err() == nil || len(s.roots) != 0 {
			t.Fatal("invalid or partial PEM bundle enabled")
		}
	}
	for _, s := range []*Snapshot{nil, Load("", nil), Disabled("unavailable"), load(t, dir, "anchors: []")} {
		if s.Status().Anchors == nil || s.Check(Proof{}, now) == "" {
			t.Fatal("empty snapshot must fail closed with a non-nil anchor list")
		}
	}
}

func TestAnchorNameIsolation(t *testing.T) {
	dir := t.TempDir()
	prod, other := newCA(t, "prod", "Ed25519", nil), newCA(t, "other", "Ed25519", nil)
	write(t, dir, "prod.pem", certPEM(prod.cert))
	write(t, dir, "other.pem", certPEM(other.cert))
	prodLeaf := sign(t, prod, leafTemplate(), newKey(t, "Ed25519"))
	otherLeaf := sign(t, other, leafTemplate(), newKey(t, "Ed25519"))
	healthy := strings.ReplaceAll(anchor, "prod", "other")
	initial := load(t, dir, trustFile+healthy)
	prodProof, otherProof := verify(t, initial, prodLeaf), verify(t, initial, otherLeaf)

	for _, tc := range []struct {
		name, bad string
	}{
		{"missing", "  - roots_file: prod.pem\n"},
		{"misspelled", strings.Replace(anchor, "name:", "nme:", 1)},
		{"alias", "  - roots_file: &other prod.pem\n    name: *other\n"},
		{"scalar", "  - malformed\n"},
		{"invalid", strings.Replace(anchor, "name: prod", "name: '@secret-content'", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Load(write(t, dir, "trust.yaml", "anchors:\n"+tc.bad+healthy), nil)
			st := s.Status()
			if s.Err() == nil || strings.Contains(st.Error, "secret-content") || len(st.Anchors) != 2 ||
				st.Anchors[0].Name != "anchors[0]" || st.Anchors[0].Error == "" || len(st.Anchors[0].Mappings) != 0 ||
				st.Anchors[1].Error != "" || len(s.roots) != 1 {
				t.Fatalf("bad anchor name was not isolated: %+v", st)
			}
			if s.Check(prodProof, now) != "anchor_disabled" || s.Check(otherProof, now) != "" ||
				verify(t, s, otherLeaf).Anchor != "other" {
				t.Fatal("incorrect trust after malformed anchor reload")
			}
		})
	}

	// Use distinct keys to exercise name collisions independently from CA
	// ownership checks. Neither valid entry can win, even around a bad entry.
	third := newCA(t, "third", "Ed25519", nil)
	write(t, dir, "third.pem", certPEM(third.cert))
	collision := strings.Replace(anchor, "prod.pem", "third.pem", 1)
	s := Load(write(t, dir, "trust.yaml", trustFile+healthy+"  - name: prod\n"+collision), nil)
	st := s.Status()
	if s.Err() == nil || len(st.Anchors) != 4 || len(s.roots) != 1 || s.Check(prodProof, now) != "anchor_disabled" ||
		s.Check(otherProof, now) != "" || verify(t, s, otherLeaf).Anchor != "other" {
		t.Fatalf("duplicate names were not isolated: %+v", st)
	}
	for _, i := range []int{0, 2, 3} {
		a := st.Anchors[i]
		if a.Name != fmt.Sprintf("anchors[%d]", i) || !strings.Contains(a.Error, "duplicate anchor name") || len(a.Mappings) != 0 {
			t.Fatalf("incorrect duplicate status: %+v", a)
		}
	}
	for _, ca := range []issuer{prod, third} {
		leaf := sign(t, ca, leafTemplate(), newKey(t, "Ed25519"))
		if _, external, reason := s.Verify([][]*x509.Certificate{{leaf, ca.cert}}, now); !external || reason != "anchor_disabled" {
			t.Fatalf("duplicate owner classification: external=%t reason=%q", external, reason)
		}
	}
}

func TestCrossSignedPaths(t *testing.T) {
	dir := t.TempDir()
	a, b := newCA(t, "root-a", "Ed25519", nil), newCA(t, "root-b", "Ed25519", nil)
	mid := newCA(t, "issuer", "ECDSA", &a)
	cross := sign(t, b, mid.cert, mid.key)
	leaf := sign(t, mid, leafTemplate(), newKey(t, "ECDSA"))
	write(t, dir, "prod.pem", certPEM(a.cert)+certPEM(b.cert))
	both := load(t, dir, trustFile)
	roots, peers := x509.NewCertPool(), x509.NewCertPool()
	both.AddRoots(roots)
	peers.AddCert(mid.cert)
	peers.AddCert(cross)
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: peers, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || len(chains) != 2 {
		t.Fatalf("expected two verified paths: %d, %v", len(chains), err)
	}
	p, ext, reason := both.Verify(chains, now)
	if !ext || reason != "" {
		t.Fatalf("same-profile paths rejected: %v %q", ext, reason)
	}
	otherIssuer := fingerprint(chains[1][1].Raw)
	denied := load(t, dir, trustFile+"    deny:\n      serials: [{issuer_fingerprint: "+otherIssuer+", serial: ab}]\n")
	if denied.Check(p, now) != "denied" {
		t.Fatal("missed serial denial on the alternative path")
	}
	refused, _, reason := denied.Verify(chains, now)
	if reason != "denied" || both.Check(refused, now) == "" {
		t.Fatal("refused proof should not be reusable")
	}
	write(t, dir, "prod.pem", certPEM(a.cert))
	write(t, dir, "other.pem", certPEM(b.cert))
	split := load(t, dir, trustFile+strings.ReplaceAll(anchor, "prod", "other"))
	if _, ext, reason := split.Verify(chains, now); !ext || reason != "ambiguous_anchor" {
		t.Fatal("paths under distinct profiles must fail closed")
	}
}
