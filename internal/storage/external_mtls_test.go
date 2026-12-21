package storage

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"gorm.io/gorm"

	"github.com/Suhaibinator/kms/internal/domain"
)

func identityAudit(name string) domain.AuditEvent {
	return domain.AuditEvent{
		EventType: "identity.write", ActorType: domain.IdentityKindAdmin, ActorIdentity: "operator",
		ResourceType: domain.ResourceIdentity, ResourceKey: name, Decision: "allow",
	}
}

func TestExternalMTLSRegistrationAndToggle(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	event := identityAudit("workload")
	in := CreateIdentityParams{Name: event.ResourceKey, Kind: domain.IdentityKindClient, ExternalMTLS: true}
	_, err := st.CreateIdentity(ctx, in)
	mustErrIs(t, err, ErrRequiredAuditUnavailable, "missing audit")
	in.Audit = &event
	for _, invalid := range []CreateIdentityParams{
		{Name: in.Name, Kind: domain.IdentityKindAdmin, ExternalMTLS: true, Audit: &event},
		{Name: in.Name, Kind: in.Kind, ExternalMTLS: true, Audit: &event, TokenHash: []byte("token")},
		{Name: in.Name, Kind: in.Kind, ExternalMTLS: true, Audit: &event, Cert: &domain.IdentityCert{Serial: "1"}},
	} {
		_, err := st.CreateIdentity(ctx, invalid)
		mustErrIs(t, err, domain.ErrInvalidArgument, "invalid registration")
	}
	id, err := st.CreateIdentity(ctx, in)
	if err != nil || !id.ExternalMTLS || id.HasToken {
		t.Fatalf("registration = %+v, %v", id, err)
	}
	list, _, err := st.ListIdentities(ctx, ListPage{})
	if err != nil || len(list) != 1 || !list[0].ExternalMTLS || len(list[0].Certs) != 0 || list[0].HasToken {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := st.SetIdentityExternalMTLS(ctx, id.Name, false, event); err != nil {
		t.Fatal(err)
	}
	if current, err := st.GetIdentityByName(ctx, id.Name); err != nil || current.ExternalMTLS {
		t.Fatalf("after opt-out = %+v, %v", current, err)
	}
	if _, err := st.CreateIdentity(ctx, CreateIdentityParams{Name: "operator", Kind: domain.IdentityKindAdmin}); err != nil {
		t.Fatal(err)
	}
	mustErrIs(t, st.SetIdentityExternalMTLS(ctx, "operator", true, identityAudit("operator")), domain.ErrInvalidArgument, "admin opt-in")
	mustErrIs(t, st.SetIdentityExternalMTLS(ctx, "missing", true, identityAudit("missing")), domain.ErrNotFound, "missing client")
	if err := st.db.Exec("UPDATE identities SET external_mtls = 1 WHERE name = 'operator'").Error; err == nil {
		t.Fatal("schema permitted an admin opt-in")
	}
	if n := auditCount(t, st); n != 2 {
		t.Fatalf("got %d audit entries, want one registration and one opt-out", n)
	}
}

func TestExternalMTLSAuditFailureRollsBack(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if _, err := st.CreateIdentity(ctx, CreateIdentityParams{Name: "existing", Kind: domain.IdentityKindClient}); err != nil {
		t.Fatal(err)
	}
	if err := st.db.Exec("CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'unavailable'); END").Error; err != nil {
		t.Fatal(err)
	}
	event := identityAudit("workload")
	in := CreateIdentityParams{Name: event.ResourceKey, Kind: domain.IdentityKindClient, ExternalMTLS: true, Audit: &event}
	_, err := st.CreateIdentity(ctx, in)
	mustErrIs(t, err, ErrRequiredAuditUnavailable, "registration")
	_, err = st.GetIdentityByName(ctx, in.Name)
	mustErrIs(t, err, domain.ErrNotFound, "failed registration")
	err = st.SetIdentityExternalMTLS(ctx, "existing", true, identityAudit("existing"))
	mustErrIs(t, err, ErrRequiredAuditUnavailable, "opt-in")
	if id, err := st.GetIdentityByName(ctx, "existing"); err != nil || id.ExternalMTLS {
		t.Fatalf("after rejected opt-in = %+v, %v", id, err)
	}
	if n := auditCount(t, st); n != 0 {
		t.Fatalf("failed transactions produced %d audit entries", n)
	}
}

func TestExternalMTLSRejectsMalformedAudit(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	in := CreateIdentityParams{Name: "workload", Kind: domain.IdentityKindClient, ExternalMTLS: true}
	for field, invalidate := range map[string]func(*domain.AuditEvent){
		"actor":    func(ev *domain.AuditEvent) { ev.ActorIdentity = "" },
		"event":    func(ev *domain.AuditEvent) { ev.EventType = "identity.read" },
		"resource": func(ev *domain.AuditEvent) { ev.ResourceType = "other" },
		"target":   func(ev *domain.AuditEvent) { ev.ResourceKey = "other" },
		"decision": func(ev *domain.AuditEvent) { ev.Decision = "deny" },
	} {
		ev := identityAudit(in.Name)
		invalidate(&ev)
		in.Audit = &ev
		_, err := st.CreateIdentity(ctx, in)
		mustErrIs(t, err, ErrRequiredAuditUnavailable, field)
	}
	_, err := st.GetIdentityForAuth(ctx, in.Name)
	mustErrIs(t, err, domain.ErrNotFound, "failed registration")

	ns := domain.NamespaceRef{Env: "prod", App: "billing"}
	seedNS(t, st, ns.Env, ns.App)
	client, err := st.CreateIdentity(ctx, CreateIdentityParams{
		Name: in.Name, Kind: in.Kind, Namespace: &ns,
		Cert: &domain.IdentityCert{Serial: "01", Fingerprint: "fp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = st.SetIdentityExternalMTLS(ctx, in.Name, true, identityAudit("other"))
	mustErrIs(t, err, ErrRequiredAuditUnavailable, "opt-in for wrong target")
	if n := auditCount(t, st); n != 0 {
		t.Fatalf("malformed events produced %d audit entries", n)
	}
	if id, err := st.GetIdentityForAuth(ctx, in.Name); err != nil || !reflect.DeepEqual(id, client) {
		t.Fatalf("lookup after rejected opt-in = %+v, %v", id, err)
	}
}

func TestExternalMTLSBaseline5Upgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kms.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := t.Context()
	hash := []byte("original")
	in := CreateIdentityParams{
		Name: "existing", Kind: domain.IdentityKindClient, TokenHash: hash,
		Cert: &domain.IdentityCert{Serial: "1", Fingerprint: "original"},
	}
	if _, err := st.CreateIdentity(ctx, in); err != nil {
		t.Fatal(err)
	}
	before, err := st.GetIdentityByName(ctx, in.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.db.Exec("ALTER TABLE identities DROP COLUMN external_mtls").Error; err != nil {
		t.Fatal(err)
	}
	if err := st.db.Exec("UPDATE schema_migrations SET version = 5").Error; err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("reject after verifying new baseline")
	err = upgradeBaselineWithVerifier(st.db, func(tx *gorm.DB) error {
		if err := verifyBaselineDB(tx); err != nil {
			return err
		}
		return sentinel
	})
	mustErrIs(t, err, sentinel, "post-DDL rejection")
	if err := verifyReleaseBaselineVersion(st.db, 5); err != nil {
		t.Fatalf("upgrade did not roll back the schema and stamp: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateKMSDatabase(path); err != nil {
		t.Fatal(err)
	}
	upgraded, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upgraded.Close() }()
	after, err := upgraded.GetIdentityByName(ctx, in.Name)
	if err != nil || !reflect.DeepEqual(after, before) || after.ExternalMTLS {
		t.Fatalf("migration changed identity %+v to %+v, %v", before, after, err)
	}
	if err := upgraded.SetIdentityExternalMTLS(ctx, in.Name, true, identityAudit(in.Name)); err != nil {
		t.Fatal(err)
	}
	if id, err := upgraded.GetIdentityByTokenHash(ctx, hash); err != nil || !id.ExternalMTLS || id.ID != before.ID {
		t.Fatalf("token lookup after opt-in = %+v, %v", id, err)
	}
	if id, err := upgraded.GetIdentityForAuth(ctx, in.Name); err != nil || !id.ExternalMTLS || id.ID != before.ID || id.Certs != nil {
		t.Fatalf("auth lookup after opt-in = %+v, %v", id, err)
	}
	if id, err := upgraded.GetIdentityByName(ctx, in.Name); err != nil || !id.ExternalMTLS || !reflect.DeepEqual(id.Certs, before.Certs) {
		t.Fatalf("certificate lookup after opt-in = %+v, %v", id, err)
	}
}
