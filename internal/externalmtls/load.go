package externalmtls

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type anchorConfig struct {
	Name               string          `yaml:"name"`
	RootsFile          string          `yaml:"roots_file"`
	AllowIntermediates bool            `yaml:"allow_intermediate_anchors"`
	MaxLifetime        *string         `yaml:"max_lifetime"`
	Mappings           []MappingStatus `yaml:"mappings"`
	Deny               struct {
		Fingerprints []string       `yaml:"fingerprints"`
		URIs         []string       `yaml:"uris"`
		Serials      []issuerSerial `yaml:"serials"`
	} `yaml:"deny"`
}

// Keep the same name grammar as core.CreateIdentity.
var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

const maxFileSize = 4 << 20

// Load reads the trust file and its PEM bundles. Startup and explicit reloads
// install the result even on Err to disable invalidated profiles. Automatic
// reloads must validate the entire candidate before replacing live trust.
// An empty path disables external trust. Pass nil for builtin only during
// offline configuration validation.
func Load(path string, builtin *x509.Certificate) *Snapshot {
	if path == "" {
		return &Snapshot{}
	}
	data, err := readFile(path, maxFileSize)
	if err != nil {
		return Disabled("external_mtls_file: " + err.Error())
	}
	anchors, ok := anchorNodes(data)
	if !ok {
		return invalidDocument(data, "external_mtls_file: expected a single YAML document containing an anchors list")
	}

	s := &Snapshot{byRoot: make(map[string]*profile)}
	digest := sha256.New()
	docHash := sha256.Sum256(data)
	digest.Write(docHash[:])
	owners := make(map[string]int)
	names := make(map[string]int)
	roots := make([][]*x509.Certificate, len(anchors))
	profiles := make([]*profile, len(anchors))
	remaining := int64(maxFileSize)
	for i, node := range anchors {
		var cfg anchorConfig
		diag := decodeAnchor(node, &cfg)
		names[cfg.Name]++
		status := AnchorStatus{Name: cfg.Name, Error: diag, Mappings: []MappingStatus{}}
		s.status.Anchors = append(s.status.Anchors, status)
		p := &profile{name: cfg.Name}
		profiles[i] = p
		if diag != "" {
			continue
		}
		bundlePath := cfg.RootsFile
		if !filepath.IsAbs(bundlePath) {
			bundlePath = filepath.Join(filepath.Dir(path), bundlePath)
		}
		// A missing or temporarily invalid bundle can be repaired in place
		// without another write to the trust document.
		s.bundles = append(s.bundles, bundlePath)
		bundle, err := readFile(bundlePath, remaining)
		if err != nil {
			s.status.Anchors[i].Error = "roots_file: " + err.Error()
			continue
		}
		remaining -= int64(len(bundle))
		// Include the owning profile, not just the sequence of readable
		// bundles. A CA moving between profiles must change the revision even
		// when one of the configured paths is missing on each load.
		nameHash := sha256.Sum256([]byte(cfg.Name))
		digest.Write(nameHash[:])
		bundleHash := sha256.Sum256(bundle)
		digest.Write(bundleHash[:])
		roots[i], err = parseRoots(bundle, cfg.AllowIntermediates, builtin)
		if err != nil {
			s.status.Anchors[i].Error = "roots_file: " + err.Error()
			continue
		}
		// Reject shared CA keys across profiles, even when their DER differs.
		// Reject both owners and keep other profiles available.
		for _, root := range roots[i] {
			key := fingerprint(root.RawSubjectPublicKeyInfo)
			if prev, ok := owners[key]; ok && prev != i {
				const msg = "roots_file: CA key shared by multiple anchors"
				s.status.Anchors[prev].Error, s.status.Anchors[i].Error = msg, msg
			}
			owners[key] = i
			s.byRoot[fingerprint(root.Raw)] = p
		}
		if err := compileRules(p, cfg); err != nil {
			s.status.Anchors[i].Error = err.Error()
			continue
		}
		s.status.Anchors[i].Mappings = append([]MappingStatus{}, cfg.Mappings...)
	}
	var diagnostics []string
	for i := range s.status.Anchors {
		st := &s.status.Anchors[i]
		// Decide ownership after seeing every entry. No duplicate may win
		// by list order. Use an index outside the valid name grammar so the
		// operator can identify each error without exposing malformed input.
		switch {
		case !validName.MatchString(st.Name):
			if anchors[i].Kind == yaml.MappingNode {
				st.Error = "name: supply up to 128 letters, digits, dots, dashes or underscores starting with a letter or digit"
			}
			st.Name = fmt.Sprintf("anchors[%d]", i)
		case names[st.Name] > 1:
			st.Error = fmt.Sprintf("name: duplicate anchor name %q", st.Name)
			st.Name = fmt.Sprintf("anchors[%d]", i)
		}
		if st.Error != "" {
			profiles[i].disabled = true
			profiles[i].name = st.Name
			st.Mappings = []MappingStatus{}
			diagnostics = append(diagnostics, fmt.Sprintf("anchor %s: %s", st.Name, st.Error))
			continue
		}
		s.roots = append(s.roots, roots[i]...)
	}
	s.status.Error = strings.Join(diagnostics, "; ")
	s.status.Revision = hex.EncodeToString(digest.Sum(nil))
	return s
}

func invalidDocument(data []byte, diagnostic string) *Snapshot {
	s := Disabled(diagnostic)
	s.status.Revision = fingerprint(data)
	return s
}

// Read the list as nodes so each profile can fail independently. Only the
// literal anchors key is allowed at the top level, with no merge or alias.
func anchorNodes(data []byte) ([]*yaml.Node, bool) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || dec.Decode(new(yaml.Node)) != io.EOF {
		return nil, false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode || len(root.Content) != 2 {
		return nil, false
	}
	key, list := root.Content[0], root.Content[1]
	if key.Kind != yaml.ScalarNode || key.Value != "anchors" || list.Kind != yaml.SequenceNode {
		return nil, false
	}
	return list.Content, true
}

func readFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open file, check path and permissions")
	}
	defer func() { _ = file.Close() }()
	b, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("cannot read file or input exceeds the 4 MiB limit")
	}
	return b, nil
}

// Decode each anchor separately so an unknown field or bad rule does not
// prevent an independent CA from loading. Do not expose raw YAML errors or
// document values to the status API.
func decodeAnchor(node *yaml.Node, cfg *anchorConfig) string {
	if node.Kind != yaml.MappingNode {
		return "expected an anchor mapping"
	}
	for i := 0; i < len(node.Content); i += 2 {
		// A prohibited alias stores the alias label in Value. It must not
		// count as a second owner of a valid anchor with the same label.
		val := node.Content[i+1]
		if node.Content[i].Value == "name" && val.Kind == yaml.ScalarNode && val.Tag != "!!null" {
			cfg.Name = val.Value
		}
	}
	if !plainYAML(node) {
		return "remove YAML aliases, merge keys and null values"
	}
	data, err := yaml.Marshal(node)
	if err != nil {
		return "invalid anchor syntax"
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if dec.Decode(cfg) != nil {
		return fmt.Sprintf("check spelling, types and duplicate fields in the anchor starting at line %d", node.Line)
	}
	if cfg.RootsFile == "" {
		return "roots_file: missing CA bundle path"
	}
	return ""
}

func plainYAML(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Tag == "!!merge" || n.Tag == "!!null" {
		return false
	}
	for _, child := range n.Content {
		if !plainYAML(child) {
			return false
		}
	}
	return true
}

func compileRules(p *profile, cfg anchorConfig) error {
	if cfg.MaxLifetime != nil {
		duration, err := time.ParseDuration(*cfg.MaxLifetime)
		if err != nil || duration <= 0 {
			return errors.New("max_lifetime: use a positive duration such as 168h")
		}
		p.maxLifetime = duration
	}
	p.identities = make(map[string]string)
	for i, m := range cfg.Mappings {
		if !validURI(m.URI) || p.identities[m.URI] != "" {
			return fmt.Errorf("mappings[%d].uri: expected a unique canonical SPIFFE ID with a workload path", i)
		}
		if !validName.MatchString(m.Identity) {
			return fmt.Errorf("mappings[%d].identity: invalid KMS identity name", i)
		}
		p.identities[m.URI] = m.Identity
	}
	p.denyURI = make(map[string]bool)
	for i, uri := range cfg.Deny.URIs {
		if !validURI(uri) {
			return fmt.Errorf("deny.uris[%d]: invalid SPIFFE ID", i)
		}
		p.denyURI[uri] = true
	}
	p.denyFingerprint = make(map[string]bool)
	for i, fp := range cfg.Deny.Fingerprints {
		if !validFingerprint(fp) {
			return fmt.Errorf("deny.fingerprints[%d]: expected a SHA-256 fingerprint in hex", i)
		}
		p.denyFingerprint[strings.ToLower(fp)] = true
	}
	p.denySerial = make(map[issuerSerial]bool)
	for i, pair := range cfg.Deny.Serials {
		pair.IssuerFingerprint = strings.ToLower(pair.IssuerFingerprint)
		pair.Serial = strings.TrimLeft(strings.ToLower(pair.Serial), "0")
		if !validFingerprint(pair.IssuerFingerprint) || len(pair.Serial) == 0 || len(pair.Serial) > 40 || strings.Trim(pair.Serial, "0123456789abcdef") != "" {
			return fmt.Errorf("deny.serials[%d]: expected issuer_fingerprint (SHA-256) and positive serial in hex", i)
		}
		p.denySerial[pair] = true
	}
	return nil
}

func validFingerprint(fp string) bool {
	_, err := hex.DecodeString(fp)
	return len(fp) == 64 && err == nil
}

// pem.Decode skips malformed blocks in search of the next valid one. Bound
// each decode to the next certificate and reject non-whitespace leftovers.
func parseRoots(data []byte, allowIntermediates bool, builtin *x509.Certificate) ([]*x509.Certificate, error) {
	const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	seen := make(map[string]bool)
	var roots []*x509.Certificate
	for data = bytes.TrimSpace(data); len(data) > 0; data = bytes.TrimSpace(data) {
		endAt := bytes.Index(data, []byte(end))
		if !bytes.HasPrefix(data, []byte(begin)) || endAt < 0 || bytes.Count(data[:endAt], []byte(begin)) != 1 {
			return nil, errors.New("expected only PEM certificates")
		}
		block, rest := pem.Decode(data[:endAt+len(end)])
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 {
			return nil, errors.New("invalid PEM certificate")
		}
		data = data[endAt+len(end):]
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid ||
			(cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, errors.New("expected a signing CA certificate")
		}
		if builtin != nil && bytes.Equal(cert.RawSubjectPublicKeyInfo, builtin.RawSubjectPublicKeyInfo) {
			return nil, errors.New("the built-in CA cannot be trusted externally")
		}
		if !allowIntermediates && (!bytes.Equal(cert.RawIssuer, cert.RawSubject) || cert.CheckSignatureFrom(cert) != nil) {
			return nil, errors.New("send intermediates with the client chain or explicitly trust them with allow_intermediate_anchors")
		}
		fp := fingerprint(cert.Raw)
		if seen[fp] {
			return nil, errors.New("duplicate CA certificate")
		}
		seen[fp] = true
		roots = append(roots, cert)
	}
	if len(roots) == 0 {
		return nil, errors.New("empty CA bundle")
	}
	return roots, nil
}
