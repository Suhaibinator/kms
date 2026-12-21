package cli

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/externalmtls"
	"github.com/Suhaibinator/kms/internal/storage"
)

func TestWatchedExternalTrustDecisions(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	cert, key, _, _ := writeServerCert(t, dir, 321)
	trust := filepath.Join(dir, "trust.yaml")
	writeClientCA(t, filepath.Join(dir, "ca.pem"), "prod")
	const good = "anchors: [{name: prod, roots_file: ca.pem}]\n"
	writeConfigFile(t, trust, good)
	body := tlsConfigBody(cert, key) + fmt.Sprintf("  external_mtls_file: %q\n", trust)
	env := newReloadEnv(t, body)
	dbPath, keyPath := initKMS(t, "ops")
	svc, _, destroy := localAdminService(t, env.c, dbPath, keyPath)
	t.Cleanup(destroy)
	holder := tlsHolderFor(t, env.running, svc)
	if holder.watcher != nil {
		t.Fatal("watching should be opt-in")
	}
	env.rewrite(t, body+"  external_mtls_watch: true\n")
	if out := env.reload(t, holder, svc); out.err != nil || holder.watcher == nil || !env.running.Security.ExternalMTLSWatch {
		t.Fatalf("enable via SIGHUP: %v", out.err)
	}
	logger, logs := observedLogger()
	rep := &recordingReporter{}
	refresh := func() externalmtls.Status {
		t.Helper()
		holder.reloadExternal(ctx, logger, svc, trust, "watch", rep)
		got, err := svc.ExternalMTLSStatus(ctx, localAdminPrincipal())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	auditCount := func() int {
		t.Helper()
		rows, _, err := svc.ListAuditEvents(ctx, localAdminPrincipal(), domain.AuditFilter{EventType: "external_mtls.reload"}, storage.ListPage{})
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	initial := holder.Current()
	before := auditCount()
	active := refresh()
	if active.Error != "" || active.Revision == "" || holder.Current() != initial || len(rep.results) != 0 || auditCount() != before {
		t.Fatalf("unchanged read republished trust: %+v", active)
	}
	writeConfigFile(t, trust, "anchors: [")
	for range 2 {
		got := refresh()
		if got.LastReloadError == "" || got.Error != "" || got.Revision != active.Revision || holder.Current() != initial {
			t.Fatalf("rejected update changed active trust: %+v", got)
		}
	}
	if auditCount() != before+1 || !slices.Equal(rep.results, []string{reloadRejected}) || logs.FilterMessage("external mTLS update rejected, keeping active trust").Len() != 1 {
		t.Fatal("duplicate fs events must produce only one failure audit, metric and log")
	}
	// An exact rollback to the active bytes must clear the error.
	writeConfigFile(t, trust, good)
	if got := refresh(); got.LastReloadError != "" || got.Revision != active.Revision || auditCount() != before+2 {
		t.Fatalf("rollback: %+v", got)
	}

	// Losing the mandatory audit must retain the active snapshot. Retry
	// those same bytes when storage recovers without a new file change.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_watch BEFORE INSERT ON audit_events
		WHEN NEW.event_type = 'external_mtls.reload' BEGIN SELECT RAISE(ABORT, 'audit offline'); END`); err != nil {
		t.Fatal(err)
	}
	writeConfigFile(t, trust, "anchors: []\n")
	if got := refresh(); !strings.Contains(got.LastReloadError, "audit") || got.Revision != active.Revision || len(got.Anchors) != 1 {
		t.Fatalf("unaudited replacement: %+v", got)
	}
	if _, err := db.ExecContext(ctx, "DROP TRIGGER fail_watch"); err != nil {
		t.Fatal(err)
	}
	if got := refresh(); got.LastReloadError != "" || got.Revision == active.Revision || len(got.Anchors) != 0 {
		t.Fatalf("retry: %+v", got)
	}
	if !slices.Equal(rep.results, []string{reloadRejected, reloadApplied, reloadRejected, reloadApplied}) {
		t.Fatalf("watch metrics: %v", rep.results)
	}
	env.rewrite(t, body)
	if out := env.reload(t, holder, svc); out.err != nil || holder.watcher != nil || env.running.Security.ExternalMTLSWatch {
		t.Fatalf("disable via SIGHUP: %v", out.err)
	}
}
