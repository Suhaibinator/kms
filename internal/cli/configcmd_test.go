package cli

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Suhaibinator/kms/internal/config"
)

// The passphrase is the one piece of secret material a configuration run can
// see. The table reports it as set/unset; the JSON document must apply exactly
// the same redaction, or `config show -o json` becomes a way to exfiltrate it.
func TestConfigShowJSONRedactsThePassphrase(t *testing.T) {
	c := newTestCLI()
	c.lookupEnv = mapLookup(map[string]string{"KMS_MASTER_PASSPHRASE": "correct-horse-battery-staple"})
	if code := c.Run([]string{"-o", "json", "config", "show"}); code != 0 {
		t.Fatalf("config show exit = %d, stderr=%s", code, c.stderr())
	}
	if strings.Contains(c.stdout(), "correct-horse-battery-staple") || strings.Contains(c.stderr(), "correct-horse-battery-staple") {
		t.Fatalf("config show leaked the passphrase:\nstdout=%s\nstderr=%s", c.stdout(), c.stderr())
	}
	document := decodeJSONStdout(t, c)
	assertJSONFields(t, document, "config_path", "config_path_source", "passphrase", "settings")
	if document["passphrase"] != "set" {
		t.Fatalf("passphrase = %v, want \"set\"", document["passphrase"])
	}
	// No config file was read, so the path is null rather than "".
	if document["config_path"] != nil || document["config_path_source"] != nil {
		t.Fatalf("config_path = %#v, config_path_source = %#v; want null", document["config_path"], document["config_path_source"])
	}
	settings, ok := document["settings"].([]any)
	if !ok || len(settings) != len(config.Settings) {
		t.Fatalf("settings = %#v, want one row per registered setting (%d)", document["settings"], len(config.Settings))
	}
	first, ok := settings[0].(map[string]any)
	if !ok {
		t.Fatalf("settings[0] = %#v", settings[0])
	}
	assertJSONFields(t, first, "key", "value", "source")
}

// The JSON rows must report the same values and provenance the table does, so
// a script and an operator never disagree about which database will be opened.
func TestConfigShowJSONReportsValuesAndProvenance(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "kms.yaml")
	writeFile(t, configPath, "storage:\n  sqlite_path: "+filepath.Join(dir, "file.db")+"\n")
	flagDB := filepath.Join(dir, "flag.db")

	c := newTestCLI()
	if code := c.Run([]string{"-o", "json", "config", "show", "--config", configPath, "--sqlite-path", flagDB}); code != 0 {
		t.Fatalf("config show exit = %d, stderr=%s", code, c.stderr())
	}
	document := decodeJSONStdout(t, c)
	if document["config_path"] != configPath || document["config_path_source"] != "flag --config" {
		t.Fatalf("config_path = %v (%v)", document["config_path"], document["config_path_source"])
	}
	if document["passphrase"] != "unset" {
		t.Fatalf("passphrase = %v, want \"unset\"", document["passphrase"])
	}
	settings, _ := document["settings"].([]any)
	found := false
	for _, raw := range settings {
		row, _ := raw.(map[string]any)
		if row["key"] != "storage.sqlite_path" {
			continue
		}
		found = true
		if row["value"] != flagDB || row["source"] != "flag --sqlite-path" {
			t.Fatalf("storage.sqlite_path row = %v", row)
		}
	}
	if !found {
		t.Fatalf("settings do not include storage.sqlite_path: %v", settings)
	}
}

// The table is a published interface; adding the JSON branch must not disturb
// it (note its own tabwriter padding, which differs from the list commands').
func TestConfigShowTableIsUnchanged(t *testing.T) {
	c := newTestCLI()
	if code := c.Run([]string{"config", "show"}); code != 0 {
		t.Fatalf("config show exit = %d, stderr=%s", code, c.stderr())
	}
	lines := strings.Split(c.stdout(), "\n")
	if lines[0] != "config file: none" || lines[1] != "" {
		t.Fatalf("header = %q / %q", lines[0], lines[1])
	}
	if !strings.HasPrefix(lines[2], "KEY") || !strings.Contains(lines[2], "VALUE") || !strings.Contains(lines[2], "SOURCE") {
		t.Fatalf("column header = %q", lines[2])
	}
	if !strings.Contains(c.stdout(), "\nKMS_MASTER_PASSPHRASE: unset\n") {
		t.Fatalf("passphrase footer missing: %s", c.stdout())
	}
}

func TestConfigValidateJSON(t *testing.T) {
	c := newTestCLI()
	if code := c.Run([]string{"-o", "json", "config", "validate"}); code != 0 {
		t.Fatalf("config validate exit = %d, stderr=%s", code, c.stderr())
	}
	document := decodeJSONStdout(t, c)
	assertJSONFields(t, document, "valid", "config_path")
	if document["valid"] != true || document["config_path"] != nil {
		t.Fatalf("document = %v", document)
	}
}

func TestConfigShowExternalMTLS(t *testing.T) {
	c := newTestCLI()
	c.lookupEnv = mapLookup(map[string]string{"KMS_EXTERNAL_MTLS_FILE": "/etc/kms/workloads.yaml"})
	if code := c.Run([]string{"config", "show"}); code != 0 {
		t.Fatalf("config show exit = %d, stderr=%s", code, c.stderr())
	}
	for _, line := range strings.Split(c.stdout(), "\n") {
		if strings.Join(strings.Fields(line), " ") == "security.external_mtls_file /etc/kms/workloads.yaml env KMS_EXTERNAL_MTLS_FILE" {
			return
		}
	}
	t.Fatalf("missing external trust path or source:\n%s", c.stdout())
}

func TestConfigValidateExternalMTLS(t *testing.T) {
	dir := t.TempDir()
	cert, key, _, _ := writeServerCert(t, dir, 1)
	writeClientCA(t, filepath.Join(dir, "workloads.pem"), "workloads")
	const valid = `anchors:
  - name: cluster-prod
    roots_file: workloads.pem
    max_lifetime: 168h
    mappings:
      - uri: spiffe://example.org/ns/billing/sa/api
        identity: billing-api
`
	for _, tc := range []struct {
		name      string
		body      string
		wantError string
	}{
		// Exercise path quoting even on systems where backslashes are literal.
		{`missing\file`, "", "cannot open file"},
		{"bad document", "anchors: [", "anchors list"},
		{"missing root", strings.Replace(valid, "workloads.pem", "missing.pem", 1), "anchor cluster-prod: roots_file"},
		{"invalid URI", strings.Replace(valid, "spiffe://example.org/ns/billing/sa/api", "kms://identity/admin", 1), "anchor cluster-prod: mappings[0].uri"},
		{"valid", valid, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".yaml")
			if tc.body != "" {
				writeFile(t, path, tc.body)
			}
			c := newTestCLI()
			code := c.Run([]string{"-o", "json", "config", "validate", "--tls-enabled", "--server-cert-file", cert,
				"--server-key-file", key, "--external-mtls-file", path})
			if tc.wantError == "" {
				if code != 0 || decodeJSONStdout(t, c)["valid"] != true {
					t.Fatalf("valid trust file: exit %d, stderr=%s", code, c.stderr())
				}
				return
			}
			if code != exitError || c.stdout() != "" {
				t.Fatalf("expected external trust validation failure for %s: exit %d, stdout=%s, stderr=%s", path, code, c.stdout(), c.stderr())
			}
			for _, want := range []string{"security.external_mtls_file", strconv.Quote(path), tc.wantError} {
				if !strings.Contains(c.stderr(), want) {
					t.Errorf("missing %q in error: %s", want, c.stderr())
				}
			}
		})
	}
}

func TestConfigValidateExternalMTLSCombinedBudget(t *testing.T) {
	dir := t.TempDir()
	cert, key, _, _ := writeServerCert(t, dir, 1)
	legacy := filepath.Join(dir, "legacy.pem")
	path := filepath.Join(dir, "trust.yaml")
	// Each CA fits alone. Together their advertised names exceed 60 KiB.
	writeClientCA(t, legacy, strings.Repeat("a", 31*1024))
	writeClientCA(t, filepath.Join(dir, "workloads.pem"), strings.Repeat("b", 31*1024))
	writeConfigFile(t, path, "anchors: [{name: prod, roots_file: workloads.pem}]\n")
	args := []string{"config", "validate", "--tls-enabled", "--server-cert-file", cert,
		"--server-key-file", key, "--external-mtls-file", path}
	c := newTestCLI()
	if code := c.Run(args); code != 0 || !strings.Contains(c.stdout(), "excludes the built-in CA") {
		t.Fatalf("offline validation: exit %d, stdout=%s, stderr=%s", code, c.stdout(), c.stderr())
	}
	c = newTestCLI()
	if code := c.Run(append(args, "--mtls-enabled", "--client-ca-file", legacy)); code != exitError || !strings.Contains(c.stderr(), "TLS advertisement budget") {
		t.Fatalf("combined CA names: exit %d, stderr=%s", code, c.stderr())
	}
}

// An invalid configuration exits non-zero with the reason on stderr; stdout
// stays empty rather than carrying a valid:false document a script could
// mistake for success.
func TestConfigValidateRejectsInvalidConfigurationWithoutADocument(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "kms.yaml")
	writeFile(t, configPath, "server:\n  grpc_addr: \"\"\n")

	c := newTestCLI()
	if code := c.Run([]string{"-o", "json", "config", "validate", "--config", configPath}); code == 0 {
		t.Fatalf("config validate accepted an empty grpc_addr; stdout=%s", c.stdout())
	}
	if c.stdout() != "" {
		t.Fatalf("failed validation wrote to stdout: %q", c.stdout())
	}
	if !strings.Contains(c.stderr(), "error: invalid configuration: ") {
		t.Fatalf("stderr = %q", c.stderr())
	}
}
