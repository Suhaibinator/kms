package config

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap/zapcore"
)

func TestDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Server.GRPCAddr != "0.0.0.0:8443" || cfg.Server.HTTPAddr != "0.0.0.0:8080" {
		t.Fatalf("default addrs = %+v", cfg.Server)
	}
	if cfg.Storage.SQLitePath != "./kms.db" {
		t.Fatalf("default sqlite = %q", cfg.Storage.SQLitePath)
	}
	if !cfg.Frontend.Enabled || !cfg.Audit.Enabled || !cfg.Metrics.Enabled {
		t.Fatalf("frontend/audit/metrics should default enabled")
	}
	// Audit history is evidence: it is kept forever until an operator opts in
	// to retention.
	if time.Duration(cfg.Audit.RetainDuration) != 0 || cfg.Audit.ArchiveDir != "" {
		t.Fatalf("audit retention defaults = %+v, want keep-forever", cfg.Audit)
	}
	if time.Duration(cfg.Watch.HeartbeatInterval) != 30*time.Second {
		t.Fatalf("heartbeat default = %v", time.Duration(cfg.Watch.HeartbeatInterval))
	}
	if time.Duration(cfg.Watch.ReleaseRetainDuration) != 90*24*time.Hour || cfg.Watch.ReleaseRetainVersions != 100 || time.Duration(cfg.Watch.ReleaseSubscriberRetainDuration) != 30*24*time.Hour {
		t.Fatalf("release retention defaults = %+v", cfg.Watch)
	}
}

func TestLoadYAMLOverlay(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  grpc_addr: "127.0.0.1:9443"
storage:
  sqlite_path: "/data/kms.db"
frontend:
  enabled: false
watch:
  heartbeat_interval: "45s"
  retain_rows: 500
log:
  level: debug
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.GRPCAddr != "127.0.0.1:9443" {
		t.Errorf("grpc_addr = %q", cfg.Server.GRPCAddr)
	}
	// Unset fields keep defaults.
	if cfg.Server.HTTPAddr != "0.0.0.0:8080" {
		t.Errorf("http_addr = %q (should keep default)", cfg.Server.HTTPAddr)
	}
	if cfg.Frontend.Enabled {
		t.Errorf("frontend should be disabled by file")
	}
	if time.Duration(cfg.Watch.HeartbeatInterval) != 45*time.Second {
		t.Errorf("heartbeat = %v", time.Duration(cfg.Watch.HeartbeatInterval))
	}
	if cfg.Watch.RetainRows != 500 {
		t.Errorf("retain_rows = %d", cfg.Watch.RetainRows)
	}
	if cfg.LogLevel() != zapcore.DebugLevel {
		t.Errorf("log level = %v", cfg.LogLevel())
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("KMS_GRPC_ADDR", "10.0.0.1:1")
	t.Setenv("KMS_HTTP_ADDR", "10.0.0.1:2")
	t.Setenv("KMS_SQLITE_PATH", "/env/kms.db")
	t.Setenv("KMS_KEK_FILE", "/env/master.key")
	t.Setenv("KMS_TLS_ENABLED", "true")
	t.Setenv("KMS_FRONTEND_ENABLED", "false")
	t.Setenv("KMS_LOG_LEVEL", "warn")

	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.GRPCAddr != "10.0.0.1:1" || cfg.Server.HTTPAddr != "10.0.0.1:2" {
		t.Errorf("env addrs = %+v", cfg.Server)
	}
	if cfg.Storage.SQLitePath != "/env/kms.db" || cfg.Encryption.KEKFile != "/env/master.key" {
		t.Errorf("env storage/kek = %+v %+v", cfg.Storage, cfg.Encryption)
	}
	if !cfg.Security.TLSEnabled {
		t.Errorf("tls should be enabled via env")
	}
	if cfg.Frontend.Enabled {
		t.Errorf("frontend should be disabled via env")
	}
	if cfg.LogLevel() != zapcore.WarnLevel {
		t.Errorf("log level = %v", cfg.LogLevel())
	}
}

func TestEnvOverridesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(path, []byte("server:\n  grpc_addr: \"1.1.1.1:1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KMS_GRPC_ADDR", "2.2.2.2:2")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.GRPCAddr != "2.2.2.2:2" {
		t.Fatalf("env should override file: %q", cfg.Server.GRPCAddr)
	}
}

func TestValidate(t *testing.T) {
	t.Run("external trust requires TLS but loads independently", func(t *testing.T) {
		dir := t.TempDir()
		cfg := Default()
		cfg.Security.ExternalMTLSFile = filepath.Join(dir, "missing.yaml")
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "external_mtls_file requires security.tls_enabled") {
			t.Fatalf("err = %v", err)
		}
		cfg.Security.TLSEnabled = true
		cfg.Security.ServerCertFile, cfg.Security.ServerKeyFile = writeTestCert(t, dir)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("an unavailable external profile should not block the TLS listener: %v", err)
		}
		if got := cfg.Redacted(); !strings.Contains(got, "external_mtls_configured=true") || strings.Contains(got, cfg.Security.ExternalMTLSFile) {
			t.Fatalf("Redacted should indicate external trust without exposing the file path: %q", got)
		}
	})
	t.Run("mtls requires tls", func(t *testing.T) {
		cfg := Default()
		cfg.Security.MTLSEnabled = true
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "tls_enabled") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tls requires cert and key", func(t *testing.T) {
		cfg := Default()
		cfg.Security.TLSEnabled = true
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "server_cert_file") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tls cert must exist", func(t *testing.T) {
		cfg := Default()
		cfg.Security.TLSEnabled = true
		cfg.Security.ServerCertFile = "/nope/server.crt"
		cfg.Security.ServerKeyFile = "/nope/server.key"
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected error for missing cert files")
		}
	})
	t.Run("valid tls with real files", func(t *testing.T) {
		dir := t.TempDir()
		cert, key := writeTestCert(t, dir)
		cfg := Default()
		cfg.Security.TLSEnabled = true
		cfg.Security.ServerCertFile = cert
		cfg.Security.ServerKeyFile = key
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})
	t.Run("defaults are valid", func(t *testing.T) {
		if err := Default().Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})
	t.Run("log level must be recognized", func(t *testing.T) {
		for _, level := range []string{"", "debug", "info", "WARN", " warning ", "error"} {
			cfg := Default()
			cfg.Log.Level = level
			if err := cfg.Validate(); err != nil {
				t.Errorf("level %q: Validate: %v", level, err)
			}
		}
		cfg := Default()
		cfg.Log.Level = "debgu"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "log.level") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("admin_require_client_cert without tls is accepted", func(t *testing.T) {
		// Deliberately not a validation error: the default is on, and a
		// TLS-less dev run must still start. serve relaxes the requirement at
		// runtime and warns instead of refusing to boot.
		cfg := Default()
		cfg.Security.AdminRequireClientCert = true
		cfg.Security.TLSEnabled = false
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
	})
}

func TestBuildServerTLS(t *testing.T) {
	t.Run("disabled returns nil", func(t *testing.T) {
		cfg := Default()
		tc, err := cfg.BuildServerTLS()
		if err != nil || tc != nil {
			t.Fatalf("expected (nil,nil), got (%v,%v)", tc, err)
		}
	})
	t.Run("tls loads cert", func(t *testing.T) {
		dir := t.TempDir()
		cert, key := writeTestCert(t, dir)
		cfg := Default()
		cfg.Security.TLSEnabled = true
		cfg.Security.ServerCertFile = cert
		cfg.Security.ServerKeyFile = key
		tc, err := cfg.BuildServerTLS()
		if err != nil {
			t.Fatalf("BuildServerTLS: %v", err)
		}
		if len(tc.Certificates) != 1 || tc.ClientAuth != tls.NoClientCert {
			t.Fatalf("tls config = %+v", tc)
		}
	})
	t.Run("mtls requires client cert", func(t *testing.T) {
		dir := t.TempDir()
		cert, key := writeTestCert(t, dir)
		cfg := Default()
		cfg.Security.TLSEnabled = true
		cfg.Security.MTLSEnabled = true
		cfg.Security.ServerCertFile = cert
		cfg.Security.ServerKeyFile = key
		cfg.Security.ClientCAFile = cert // reuse the self-signed cert as a CA bundle
		tc, err := cfg.BuildServerTLS()
		if err != nil {
			t.Fatalf("BuildServerTLS: %v", err)
		}
		if tc.ClientAuth != tls.RequireAndVerifyClientCert || tc.ClientCAs == nil {
			t.Fatalf("mtls not configured: %+v", tc)
		}
	})
}

func TestRedactedNoSecretsDumped(t *testing.T) {
	cfg := Default()
	cfg.Encryption.KEKFile = "/etc/secret/master.key"
	red := cfg.Redacted()
	if strings.Contains(red, "/etc/secret/master.key") {
		t.Fatalf("Redacted leaked the kek file path: %q", red)
	}
	if !strings.Contains(red, "kek_file=set") {
		t.Fatalf("Redacted should indicate kek presence: %q", red)
	}
	if !strings.Contains(red, "grpc_addr=") {
		t.Fatalf("Redacted missing addresses: %q", red)
	}
	// The startup line is how an operator confirms which optional surfaces are
	// live, so every feature toggle has to appear in it.
	for _, want := range []string{"frontend=true", "audit=true", "metrics=true"} {
		if !strings.Contains(red, want) {
			t.Errorf("Redacted missing %s: %q", want, red)
		}
	}
}

// TestMetricsEnabledDefaultsOnAndIsDisableable pins the toggle an operator who
// does not want /metrics reachable reaches for: on by default, off from the
// config file.
func TestMetricsEnabledDefaultsOnAndIsDisableable(t *testing.T) {
	if !Default().Metrics.Enabled {
		t.Fatal("metrics.enabled should default to true")
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("metrics:\n  enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Metrics.Enabled {
		t.Error("metrics.enabled should be false after the file overlay")
	}
	// The file names only metrics, so every other toggle keeps its default.
	if !cfg.Audit.Enabled || !cfg.Frontend.Enabled {
		t.Errorf("unrelated toggles changed: %+v", cfg)
	}
	if !strings.Contains(cfg.Redacted(), "metrics=false") {
		t.Errorf("Redacted should report the disabled exporter: %q", cfg.Redacted())
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load("/no/such/config.yaml"); err == nil {
		t.Fatalf("expected error for missing config file")
	}
}
