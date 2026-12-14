package storage

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"gorm.io/gorm"

	"github.com/Suhaibinator/kms/internal/domain"
)

func TestListParametersPagesOnlyResolvableVersions(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	ns := seedNS(t, st, "prod", "app").NamespaceRef
	for _, key := range []string{"cfg/a", "cfg/b", "cfg/c", "cfg/d", "cfg/e", "other"} {
		r := domain.Ref{NS: ns, Key: key}
		if _, _, err := st.PutParameter(ctx, r, "old", "", "", "alice"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := st.PutParameter(ctx, r, key, "text/plain", `{"k":2}`, "bob"); err != nil {
			t.Fatal(err)
		}
	}
	// Missing current labels and dangling versions are omitted by snapshots.
	// They must not consume list slots or produce a phantom final page.
	if err := st.db.Exec(`DELETE FROM parameter_labels WHERE label = 'current'
		AND parameter_id IN (SELECT id FROM parameters WHERE name IN ('cfg/a','cfg/e'))`).Error; err != nil {
		t.Fatal(err)
	}
	if err := st.db.Exec(`DELETE FROM parameter_versions WHERE version_number = 2
		AND parameter_id IN (SELECT id FROM parameters WHERE name = 'cfg/c')`).Error; err != nil {
		t.Fatal(err)
	}

	var token string
	for _, key := range []string{"cfg/b", "cfg/d"} {
		page, next, err := st.ListParameters(ctx, ns, "cfg", ListPage{Limit: 1, Token: token})
		if err != nil {
			t.Fatal(err)
		}
		want, err := st.GetParameter(ctx, domain.Ref{NS: ns, Key: key}, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(page) != 1 || !reflect.DeepEqual(page[0], want) {
			t.Fatalf("page after %q = %+v, want %+v", token, page, want)
		}
		token = next
	}
	if token != "" {
		t.Fatalf("unexpected token after last result: %q", token)
	}
}

func TestListParametersBatchesReads(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	ns := seedNS(t, st, "prod", "app").NamespaceRef
	for i := range 10 {
		r := domain.Ref{NS: ns, Key: fmt.Sprintf("k%d", i)}
		if _, _, err := st.PutParameter(ctx, r, "1", "", "", "alice"); err != nil {
			t.Fatal(err)
		}
	}

	queries := 0
	count := func(*gorm.DB) { queries++ }
	if err := st.db.Callback().Query().After("gorm:query").Register("test:count_queries", count); err != nil {
		t.Fatal(err)
	}
	if err := st.db.Callback().Row().After("gorm:row").Register("test:count_rows", count); err != nil {
		t.Fatal(err)
	}
	page, _, err := st.ListParameters(ctx, ns, "", ListPage{})
	if err != nil || len(page) != 10 {
		t.Fatalf("ListParameters returned %d rows, err = %v", len(page), err)
	}
	if queries > 3 { // namespace, current versions, labels
		t.Fatalf("ListParameters executed %d queries for %d rows", queries, len(page))
	}
}

func TestSnapshotParametersManyNamespaces(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	first := seedNS(t, st, "prod", "a")
	last := seedNS(t, st, "prod", "z")
	for _, ns := range []domain.Namespace{first, last} {
		if _, _, err := st.PutParameter(ctx, domain.Ref{NS: ns.NamespaceRef, Key: "k"}, ns.App, "", "", "u"); err != nil {
			t.Fatal(err)
		}
	}

	// An unsorted request larger than SQLite's expression depth limit with
	// a repeated namespace spanning batches. Missing namespaces are skipped.
	namespaces := []domain.NamespaceRef{last.NamespaceRef}
	for i := range 1000 {
		namespaces = append(namespaces, nsRef("prod", fmt.Sprintf("n%d", i)))
	}
	namespaces = append(namespaces, first.NamespaceRef, last.NamespaceRef)
	got, revision, err := st.SnapshotParameters(ctx, namespaces)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Value != "a" || got[1].Value != "z" || revision == 0 {
		t.Fatalf("snapshot = %+v, revision %d", got, revision)
	}
	if namespaces[0] != last.NamespaceRef {
		t.Fatal("snapshot mutated caller's namespace list")
	}

	ctx, err = BindNamespaceIncarnation(ctx, last.NamespaceRef, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, revision, err = st.SnapshotParameters(ctx, namespaces)
	if !errors.Is(err, domain.ErrAborted) || got != nil || revision != 0 {
		t.Fatalf("changed namespace in later batch returned %+v, revision %d, err = %v", got, revision, err)
	}
}

func TestSnapshotParametersManyLabels(t *testing.T) {
	st := newStore(t)
	ns := seedNS(t, st, "prod", "app")
	// Exceed SQLite's 32766-variable limit. Seed the rows directly so this
	// exercises the read path without thousands of write transactions.
	const total = 32767
	if err := st.db.Exec(`WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i < ?)
		INSERT INTO parameters (namespace_id, name, created_at, updated_at)
		SELECT ?, printf('k%05d',i), '', '' FROM seq`, total, ns.ID).Error; err != nil {
		t.Fatal(err)
	}
	if err := st.db.Exec(`INSERT INTO parameter_versions (parameter_id, version_number, value, created_at)
		SELECT id, 1, name, '' FROM parameters`).Error; err != nil {
		t.Fatal(err)
	}
	if err := st.db.Exec(`INSERT INTO parameter_labels (parameter_id, label, version_number)
		SELECT id, 'current', 1 FROM parameters`).Error; err != nil {
		t.Fatal(err)
	}
	got := mustSnapshot(t, st, context.Background(), []domain.NamespaceRef{ns.NamespaceRef})
	if len(got) != total {
		t.Fatalf("snapshot length = %d, want %d", len(got), total)
	}
	for i, p := range got {
		if p.Value != fmt.Sprintf("k%05d", i+1) || p.Labels[domain.LabelCurrent] != 1 {
			t.Fatalf("snapshot row %d = %+v", i, p)
		}
	}
}
