// Package config loads the parameter-store server configuration from built-in
// defaults, a YAML file, KMS_* environment variables, and command-line flags,
// validates the result, and builds the server TLS configuration.
//
// Every setting has exactly one YAML key, one environment variable, and one
// flag, all declared in the Settings registry. Precedence, lowest to highest:
// built-in defaults, YAML file, environment variables, flags. Resolve applies
// the layers and reports where each value came from. Values that may contain
// sensitive material are never logged wholesale; use Redacted for startup
// logging.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"go.uber.org/zap/zapcore"
)

// Config is the fully resolved server configuration.
type Config struct {
	Server     ServerConfig     `yaml:"server"`
	Storage    StorageConfig    `yaml:"storage"`
	Security   SecurityConfig   `yaml:"security"`
	Encryption EncryptionConfig `yaml:"encryption"`
	Frontend   FrontendConfig   `yaml:"frontend"`
	Audit      AuditConfig      `yaml:"audit"`
	Metrics    MetricsConfig    `yaml:"metrics"`
	Watch      WatchConfig      `yaml:"watch"`
	Log        LogConfig        `yaml:"log"`
}

// ServerConfig holds listener addresses and per-operation server budgets.
type ServerConfig struct {
	GRPCAddr       string               `yaml:"grpc_addr"`
	HTTPAddr       string               `yaml:"http_addr"`
	VerifyDefaults VerifyDefaultsConfig `yaml:"verify_defaults"`
}

// VerifyDefaultsConfig bounds the value-free VerifyReleaseDefaults oracle per
// calling identity. RequestsPerHour and Burst form the request token bucket;
// MinVerifyDefaultsMismatchBudget is the smallest accepted mismatch budget.
// The budget doubles as the bucket capacity, so anything below one maximal
// request (256 entries plus the schema bit) would make some valid requests
// permanently refusable.
const MinVerifyDefaultsMismatchBudget = 300

// MismatchBudgetPerHour caps how many non-matching verdicts one identity may
// obtain per hour, so an attacker cannot use the endpoint to test candidate
// values at scale. All budgets are enforced per server instance.
type VerifyDefaultsConfig struct {
	RequestsPerHour       int `yaml:"requests_per_hour"`
	Burst                 int `yaml:"burst"`
	MismatchBudgetPerHour int `yaml:"mismatch_budget_per_hour"`
}

// StorageConfig holds the SQLite location.
type StorageConfig struct {
	SQLitePath string `yaml:"sqlite_path"`
}

// SecurityConfig holds transport-security settings.
type SecurityConfig struct {
	TLSEnabled     bool   `yaml:"tls_enabled"`
	MTLSEnabled    bool   `yaml:"mtls_enabled"`
	ServerCertFile string `yaml:"server_cert_file"`
	ServerKeyFile  string `yaml:"server_key_file"`
	ClientCAFile   string `yaml:"client_ca_file"`
	// ExternalMTLSFile names the optional workload trust and identity mapping
	// file. Its anchors are independent of the transport-only ClientCAFile.
	ExternalMTLSFile string `yaml:"external_mtls_file"`
	// ExternalMTLSWatch automatically applies valid changes to the trust file
	// and CA bundles. With no trust file configured the watcher is dormant.
	ExternalMTLSWatch bool `yaml:"external_mtls_watch"`
	// TrustProxyHeaders enables honoring X-Forwarded-For for the HTTP client
	// IP (rate-limit key + audit source IP). Enable ONLY behind a trusted
	// reverse proxy; otherwise clients can spoof it. Default false.
	TrustProxyHeaders bool `yaml:"trust_proxy_headers"`
	// AdminRequireClientCert makes an admin identity present a client
	// certificate issued by the built-in CA *in addition to* its bearer token,
	// on both listeners. Default true. It cannot be enforced when tls_enabled
	// is false (no certificate ever reaches the server), so serve relaxes it
	// with a startup warning rather than failing validation.
	AdminRequireClientCert bool `yaml:"admin_require_client_cert"`
}

// EncryptionConfig points at the local master-key file (may be empty for
// passphrase mode).
type EncryptionConfig struct {
	KEKFile string `yaml:"kek_file"`
}

// FrontendConfig toggles the embedded frontend.
type FrontendConfig struct {
	Enabled bool `yaml:"enabled"`
}

// AuditConfig toggles audit logging and bounds how long its rows are kept.
type AuditConfig struct {
	Enabled bool `yaml:"enabled"`
	// RetainDuration is how long audit rows are kept. Zero — the default —
	// keeps them forever: audit history is evidence, so it is never discarded
	// unless an operator asks for it.
	RetainDuration Duration `yaml:"retain_duration"`
	// ArchiveDir receives a JSONL copy of every row before it is retired, so
	// enabling retention does not have to mean losing the history. Empty
	// discards retired rows.
	ArchiveDir string `yaml:"archive_dir"`
}

// MetricsConfig toggles the Prometheus exporter and its /metrics endpoint.
// Default true: the series carry closed-set labels only — counts, latencies,
// and sizes, never a namespace, identity, key, client, IP, or request ID — so
// exposing them costs nothing an operator has to reason about. Turn it off
// where the endpoint would be reachable by anyone who should not learn the
// server's load or posture.
type MetricsConfig struct {
	Enabled bool `yaml:"enabled"`
}

// WatchConfig holds watch/hot-reload tuning.
type WatchConfig struct {
	HeartbeatInterval               Duration `yaml:"heartbeat_interval"`
	RetainDuration                  Duration `yaml:"retain_duration"`
	RetainRows                      int      `yaml:"retain_rows"`
	ReleaseRetainDuration           Duration `yaml:"release_retain_duration"`
	ReleaseRetainVersions           int      `yaml:"release_retain_versions"`
	ReleaseSubscriberRetainDuration Duration `yaml:"release_subscriber_retain_duration"`
}

// LogConfig holds logging settings.
type LogConfig struct {
	Level string `yaml:"level"`
}

// Default returns the built-in configuration with every default filled in.
func Default() Config {
	return Config{
		Server: ServerConfig{
			GRPCAddr: "0.0.0.0:8443",
			HTTPAddr: "0.0.0.0:8080",
			VerifyDefaults: VerifyDefaultsConfig{
				RequestsPerHour:       60,
				Burst:                 10,
				MismatchBudgetPerHour: 500,
			},
		},
		Storage: StorageConfig{
			SQLitePath: "./kms.db",
		},
		// The Security block exists solely to default AdminRequireClientCert to
		// true; every other field's zero value is its default.
		Security:   SecurityConfig{AdminRequireClientCert: true},
		Encryption: EncryptionConfig{},
		Frontend:   FrontendConfig{Enabled: true},
		// RetainDuration 0 and an empty ArchiveDir are the defaults: keep audit
		// history forever.
		Audit:   AuditConfig{Enabled: true},
		Metrics: MetricsConfig{Enabled: true},
		Watch: WatchConfig{
			HeartbeatInterval:               Duration(30 * time.Second),
			RetainDuration:                  Duration(24 * time.Hour),
			RetainRows:                      10000,
			ReleaseRetainDuration:           Duration(90 * 24 * time.Hour),
			ReleaseRetainVersions:           100,
			ReleaseSubscriberRetainDuration: Duration(30 * 24 * time.Hour),
		},
		Log: LogConfig{Level: "info"},
	}
}

// Load resolves configuration from defaults, an optional YAML file, and
// environment overrides. An empty path skips the file. It does not run
// semantic validation; call Validate separately. Callers that also want flag
// overrides or provenance use Resolve directly.
func Load(path string) (Config, error) {
	cfg, _, err := Resolve(Options{Path: path})
	return cfg, err
}

// ApplyEnv overlays KMS_* environment variables onto the config. Only
// variables that are set take effect. A malformed value is a hard error rather
// than being silently ignored, so an operator who writes KMS_TLS_ENABLED=yes
// gets told instead of unknowingly running without TLS.
func (c *Config) ApplyEnv() error {
	return applyEnv(c, os.LookupEnv, nil)
}

// Validate checks cross-field constraints and the listener's TLS files.
// External trust is loaded separately so a bad profile can be disabled
// without blocking the built-in CA or unrelated profiles.
func (c Config) Validate() error {
	if c.Server.GRPCAddr == "" {
		return fmt.Errorf("server.grpc_addr must not be empty")
	}
	if c.Server.HTTPAddr == "" {
		return fmt.Errorf("server.http_addr must not be empty")
	}
	if c.Storage.SQLitePath == "" {
		return fmt.Errorf("storage.sqlite_path must not be empty")
	}
	if c.Server.VerifyDefaults.RequestsPerHour <= 0 {
		return fmt.Errorf("server.verify_defaults.requests_per_hour must be positive")
	}
	if c.Server.VerifyDefaults.Burst <= 0 {
		return fmt.Errorf("server.verify_defaults.burst must be positive")
	}
	if c.Server.VerifyDefaults.MismatchBudgetPerHour < MinVerifyDefaultsMismatchBudget {
		return fmt.Errorf("server.verify_defaults.mismatch_budget_per_hour must be at least %d (one full 256-entry request plus a schema mismatch, with headroom)", MinVerifyDefaultsMismatchBudget)
	}
	if c.Security.MTLSEnabled && !c.Security.TLSEnabled {
		return fmt.Errorf("security.mtls_enabled requires security.tls_enabled")
	}
	if c.Security.ExternalMTLSFile != "" && !c.Security.TLSEnabled {
		return fmt.Errorf("security.external_mtls_file requires security.tls_enabled")
	}
	if c.Security.TLSEnabled {
		if c.Security.ServerCertFile == "" || c.Security.ServerKeyFile == "" {
			return fmt.Errorf("security.tls_enabled requires server_cert_file and server_key_file")
		}
		if err := fileMustExist(c.Security.ServerCertFile, "security.server_cert_file"); err != nil {
			return err
		}
		if err := fileMustExist(c.Security.ServerKeyFile, "security.server_key_file"); err != nil {
			return err
		}
	}
	if c.Security.MTLSEnabled {
		if c.Security.ClientCAFile == "" {
			return fmt.Errorf("security.mtls_enabled requires client_ca_file")
		}
		if err := fileMustExist(c.Security.ClientCAFile, "security.client_ca_file"); err != nil {
			return err
		}
	}
	if time.Duration(c.Audit.RetainDuration) < 0 {
		return fmt.Errorf("audit.retain_duration must not be negative (0 keeps audit history forever)")
	}
	if c.Audit.ArchiveDir != "" && time.Duration(c.Audit.RetainDuration) <= 0 {
		return fmt.Errorf("audit.archive_dir requires audit.retain_duration")
	}
	if c.Audit.ArchiveDir != "" {
		if err := dirMustExist(c.Audit.ArchiveDir, "audit.archive_dir"); err != nil {
			return err
		}
	}
	if time.Duration(c.Watch.HeartbeatInterval) <= 0 {
		return fmt.Errorf("watch.heartbeat_interval must be positive")
	}
	if time.Duration(c.Watch.RetainDuration) <= 0 {
		return fmt.Errorf("watch.retain_duration must be positive")
	}
	if c.Watch.RetainRows <= 0 {
		return fmt.Errorf("watch.retain_rows must be positive")
	}
	if time.Duration(c.Watch.ReleaseRetainDuration) <= 0 {
		return fmt.Errorf("watch.release_retain_duration must be positive")
	}
	if c.Watch.ReleaseRetainVersions <= 0 {
		return fmt.Errorf("watch.release_retain_versions must be positive")
	}
	if time.Duration(c.Watch.ReleaseSubscriberRetainDuration) <= 0 {
		return fmt.Errorf("watch.release_subscriber_retain_duration must be positive")
	}
	if !validLogLevel(c.Log.Level) {
		return fmt.Errorf("log.level %q is not one of debug, info, warn, error", c.Log.Level)
	}
	return nil
}

// validLogLevel reports whether level names a level LogLevel maps. An empty
// value is the default (info); anything else unrecognized is almost certainly
// a typo, and a typo must not quietly turn a debug session into an info one —
// on a hot reload the whole reload is rejected instead.
func validLogLevel(level string) bool {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "debug", "info", "warn", "warning", "error":
		return true
	default:
		return false
	}
}

func fileMustExist(path, label string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s: %s is a directory, expected a file", label, path)
	}
	return nil
}

// dirMustExist rejects an archive location that does not exist yet: retention
// never creates it, so a typo would otherwise surface as a failed pass every
// five minutes instead of a refused start.
func dirMustExist(path, label string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s: %s is not a directory", label, path)
	}
	return nil
}

// BuildServerTLS builds the server *tls.Config from the security settings, or
// returns (nil, nil) when TLS is disabled. When mtls_enabled is set it loads
// the client CA bundle and requires+verifies client certificates.
func (c Config) BuildServerTLS() (*tls.Config, error) {
	cfg, _, err := c.BuildServerTLSWithSize()
	return cfg, err
}

// BuildServerTLSWithSize also returns the wire size of the CA names advertised
// in the TLS CertificateRequest. Count them from the exact material loaded.
func (c Config) BuildServerTLSWithSize() (*tls.Config, int, error) {
	var size int
	if !c.Security.TLSEnabled {
		return nil, 0, nil
	}
	cert, err := tls.LoadX509KeyPair(c.Security.ServerCertFile, c.Security.ServerKeyFile)
	if err != nil {
		return nil, 0, fmt.Errorf("loading server key pair: %w", err)
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if c.Security.MTLSEnabled {
		pool, n, err := c.ClientCAPool()
		if err != nil {
			return nil, 0, err
		}
		size = n
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, size, nil
}

// ClientCAPool loads the configured client CAs and counts their encoded
// names. Offline trust validation can use it without opening a serving key.
func (c Config) ClientCAPool() (*x509.CertPool, int, error) {
	pool := x509.NewCertPool()
	if !c.Security.MTLSEnabled {
		return pool, 0, nil
	}
	var size int
	bundle, err := os.ReadFile(c.Security.ClientCAFile)
	if err != nil {
		return nil, 0, fmt.Errorf("reading client CA file: %w", err)
	}
	// Match AppendCertsFromPEM's handling of unrelated PEM blocks.
	seen := make(map[string]bool)
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 || seen[string(block.Bytes)] {
			continue
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		seen[string(block.Bytes)] = true
		pool.AddCert(ca)
		size += 2 + len(ca.RawSubject)
	}
	if size == 0 {
		return nil, 0, fmt.Errorf("no certificates found in client CA file %s", c.Security.ClientCAFile)
	}
	return pool, size, nil
}

// Redacted returns a single-line, log-safe summary of the configuration. It
// includes addresses, paths, and feature flags but is deliberately conservative
// so no accidentally-sensitive value is ever dumped wholesale.
func (c Config) Redacted() string {
	kek := "unset"
	if c.Encryption.KEKFile != "" {
		kek = "set"
	}
	return fmt.Sprintf(
		"grpc_addr=%s http_addr=%s sqlite_path=%s tls=%t mtls=%t external_mtls_configured=%t external_mtls_watch=%t admin_require_client_cert=%t kek_file=%s frontend=%t audit=%t "+
			"audit_retain_duration=%s audit_archive_dir=%s metrics=%t "+
			"heartbeat=%s retain_duration=%s retain_rows=%d release_retain_duration=%s release_retain_versions=%d release_subscriber_retain_duration=%s "+
			"verify_defaults_requests_per_hour=%d verify_defaults_burst=%d verify_defaults_mismatch_budget_per_hour=%d log_level=%s",
		c.Server.GRPCAddr, c.Server.HTTPAddr, c.Storage.SQLitePath,
		c.Security.TLSEnabled, c.Security.MTLSEnabled, c.Security.ExternalMTLSFile != "", c.Security.ExternalMTLSWatch, c.Security.AdminRequireClientCert, kek,
		c.Frontend.Enabled, c.Audit.Enabled,
		// The archive directory is a path, not a credential: an operator
		// debugging retention needs to see where rows are being written.
		time.Duration(c.Audit.RetainDuration), c.Audit.ArchiveDir, c.Metrics.Enabled,
		time.Duration(c.Watch.HeartbeatInterval), time.Duration(c.Watch.RetainDuration),
		c.Watch.RetainRows, time.Duration(c.Watch.ReleaseRetainDuration), c.Watch.ReleaseRetainVersions,
		time.Duration(c.Watch.ReleaseSubscriberRetainDuration),
		c.Server.VerifyDefaults.RequestsPerHour, c.Server.VerifyDefaults.Burst, c.Server.VerifyDefaults.MismatchBudgetPerHour,
		c.Log.Level)
}

// LogLevel maps the configured level string to a zapcore.Level, defaulting to
// info for empty or unrecognized values.
func (c Config) LogLevel() zapcore.Level {
	switch strings.ToLower(strings.TrimSpace(c.Log.Level)) {
	case "debug":
		return zapcore.DebugLevel
	case "warn", "warning":
		return zapcore.WarnLevel
	case "error":
		return zapcore.ErrorLevel
	default:
		return zapcore.InfoLevel
	}
}
