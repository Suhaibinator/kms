// Package externalmtls holds immutable, operator-configured client CA profiles.
// A Snapshot must travel with the TLS configuration it supplied the roots for.
// A Proof carries the result of mapping a particular connection, so rechecks
// never consult a different generation's identity mappings.
package externalmtls

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"slices"
	"time"
)

// Snapshot is read-only after Load. Its zero value grants no external trust.
type Snapshot struct {
	status  Status
	bundles []string // Local watch dependencies, never exposed in status.
	// Only roots from enabled profiles are advertised. Keep disabled profiles
	// indexed too so a legacy TLS root cannot make a disabled mapping valid.
	roots  []*x509.Certificate
	byRoot map[string]*profile
}

type Status struct {
	Revision string `json:"revision"`
	Error    string `json:"error"`
	// LastReloadError describes a rejected watched update. The other fields
	// always describe the configuration still in use.
	LastReloadError string         `json:"last_reload_error,omitempty"`
	Anchors         []AnchorStatus `json:"anchors"`
}

type AnchorStatus struct {
	Name     string          `json:"name"`
	Error    string          `json:"error"`
	Mappings []MappingStatus `json:"mappings"`
}

type MappingStatus struct {
	URI               string `json:"uri" yaml:"uri"`
	Identity          string `json:"identity" yaml:"identity"`
	LastSuccessUnixMS int64  `json:"last_success_unix_ms" yaml:"-"`
	LastSerial        string `json:"last_serial" yaml:"-"`
}

type profile struct {
	name            string
	disabled        bool
	maxLifetime     time.Duration
	identities      map[string]string
	denyFingerprint map[string]bool
	denyURI         map[string]bool
	denySerial      map[issuerSerial]bool
}

type issuerSerial struct {
	IssuerFingerprint string `yaml:"issuer_fingerprint"`
	Serial            string `yaml:"serial"`
}

// Disabled returns an empty trust snapshot with a safe diagnostic.
func Disabled(reason string) *Snapshot {
	return &Snapshot{status: Status{Error: reason}}
}

// Disabled drops all grants but keeps the failed candidate's revision and
// bundle paths so a subsequent file repair can be detected.
func (s *Snapshot) Disabled(reason string) *Snapshot {
	return &Snapshot{status: Status{Revision: s.status.Revision, Error: reason}, bundles: s.bundles}
}

// Err reports any configuration problem, including isolated profile errors.
// Valid, unrelated profiles still work when a single profile is disabled.
func (s *Snapshot) Err() error {
	if s == nil || s.status.Error == "" {
		return nil
	}
	return errors.New(s.status.Error)
}

// Status returns a copy that can be enriched with observations by the caller.
func (s *Snapshot) Status() Status {
	var out Status
	if s != nil {
		out = s.status
	}
	out.Anchors = append([]AnchorStatus{}, out.Anchors...)
	for i := range out.Anchors {
		out.Anchors[i].Mappings = slices.Clone(out.Anchors[i].Mappings)
	}
	return out
}

// AddRoots adds only explicit, validated trust anchors to the listener pool.
// It returns a conservative upper bound on their encoded TLS name list size.
func (s *Snapshot) AddRoots(pool *x509.CertPool) (size int) {
	if s == nil {
		return
	}
	for _, root := range s.roots {
		pool.AddCert(root)
		size += 2 + len(root.RawSubject)
	}
	return size
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}
