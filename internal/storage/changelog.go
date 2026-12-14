package storage

import (
	"cmp"
	"context"
	"database/sql"
	"math"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/Suhaibinator/kms/internal/domain"
)

// CurrentRevision returns the latest assigned revision (0 on a fresh DB). It
// reads sqlite_sequence so it survives pruning of all change_log rows.
func (s *SQLStore) CurrentRevision(ctx context.Context) (uint64, error) {
	return s.currentRevision(s.db.WithContext(ctx))
}

func (s *SQLStore) currentRevision(db *gorm.DB) (uint64, error) {
	var seq []int64
	if err := db.Raw("SELECT seq FROM sqlite_sequence WHERE name = 'change_log'").Scan(&seq).Error; err != nil {
		return 0, err
	}
	if len(seq) == 0 || seq[0] < 0 {
		return 0, nil
	}
	return uint64(seq[0]), nil
}

// OldestRetainedRevision returns the smallest revision still in the change log,
// or 0 when the log is empty.
func (s *SQLStore) OldestRetainedRevision(ctx context.Context) (uint64, error) {
	var v int64
	if err := s.db.WithContext(ctx).Raw("SELECT COALESCE(MIN(revision), 0) FROM change_log").Scan(&v).Error; err != nil {
		return 0, err
	}
	if v < 0 {
		return 0, nil
	}
	return uint64(v), nil
}

// ListChangesSince returns entries with revision > since, ascending, up to
// limit.
func (s *SQLStore) ListChangesSince(ctx context.Context, since uint64, limit int) ([]domain.ChangeLogEntry, error) {
	limit = clampLimit(limit)
	var rows []changeLogModel
	if err := s.db.WithContext(ctx).Where("revision > ?", since).
		Order("revision ASC").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]domain.ChangeLogEntry, 0, len(rows))
	for _, m := range rows {
		out = append(out, toChangeEntry(m))
	}
	return out, nil
}

// PruneChangeLog applies retention without a dispatch cursor, for offline use.
func (s *SQLStore) PruneChangeLog(ctx context.Context, keepDuration time.Duration, maxRows int) (int, error) {
	return s.PruneChangeLogThrough(ctx, keepDuration, maxRows, math.MaxInt64)
}

// PruneChangeLogThrough deletes dispatched entries that are older than
// keepDuration or outside the newest maxRows. Both limits are computed over
// the whole log, but neither may delete a revision above through.
func (s *SQLStore) PruneChangeLogThrough(ctx context.Context, keepDuration time.Duration, maxRows int, through uint64) (int, error) {
	var deleted int64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		// keepThreshold: the smallest revision retained by the maxRows policy.
		// Rows with revision < keepThreshold are beyond the maxRows newest.
		var keepThreshold int64
		if maxRows <= 0 {
			// Retain zero rows by count: delete everything.
			keepThreshold = math.MaxInt64
		} else {
			var rev []int64
			if err := tx.Raw(
				"SELECT revision FROM change_log ORDER BY revision DESC LIMIT 1 OFFSET ?",
				maxRows-1,
			).Scan(&rev).Error; err != nil {
				return err
			}
			if len(rev) > 0 {
				keepThreshold = rev[0]
			}
			// Fewer than maxRows rows: keepThreshold stays 0 (delete none by count).
		}
		cutoff := fmtTime(time.Now().Add(-keepDuration))
		res := tx.Exec("DELETE FROM change_log WHERE revision <= ? AND (created_at < ? OR revision < ?)",
			through, cutoff, keepThreshold)
		if res.Error != nil {
			return res.Error
		}
		deleted = res.RowsAffected
		return nil
	})
	if err != nil {
		return 0, err
	}
	return int(deleted), nil
}

// snapshotNamespaceIDs resolves one batch of distinct namespaces. Missing
// namespaces are skipped unless the caller pinned an exact namespace row.
func snapshotNamespaceIDs(tx *gorm.DB, namespaces []domain.NamespaceRef) ([]int64, error) {
	var where []string
	var whereArgs []any
	expected := map[domain.NamespaceRef]int64{}
	for _, ns := range namespaces {
		if id, ok := ExpectedNamespaceIncarnation(tx.Statement.Context, ns); ok {
			where = append(where, "(env = ? AND app = ? AND id = ?)")
			whereArgs = append(whereArgs, ns.Env, ns.App, id)
			expected[ns] = id
		} else {
			where = append(where, "(env = ? AND app = ?)")
			whereArgs = append(whereArgs, ns.Env, ns.App)
		}
	}
	var nsRows []namespaceModel
	if err := tx.Select("id", "env", "app").Where(strings.Join(where, " OR "), whereArgs...).Find(&nsRows).Error; err != nil {
		return nil, err
	}
	ids := make([]int64, len(nsRows))
	found := make(map[domain.NamespaceRef]int64, len(nsRows))
	for i, m := range nsRows {
		ids[i] = m.ID
		found[domain.NamespaceRef{Env: m.Env, App: m.App}] = m.ID
	}
	for ns, id := range expected {
		if found[ns] != id {
			return nil, domain.Errorf(domain.ErrAborted, "subscribed namespace changed during request; retry")
		}
	}
	return ids, nil
}

// SnapshotParameters returns, in one consistent read transaction, the current
// revision and the "current" value of every parameter in the given namespaces
// (WHERE namespace_id IN (...)). Authorization is namespace-level and checked
// once at subscribe time, so the snapshot is the whole authorized namespace.
//
// The store DSN normally requests BEGIN IMMEDIATE for writes, but ReadOnly below
// makes the SQLite driver use a deferred read transaction. That preserves one
// consistent revision/data snapshot without reserving the global writer lock
// during reconnect storms. All namespace and label batches share this snapshot.
func (s *SQLStore) SnapshotParameters(ctx context.Context, namespaces []domain.NamespaceRef) ([]domain.Parameter, uint64, error) {
	// Keep each OR expression below SQLite's expression-depth limit, even
	// with three predicates per namespace. Sorting before batching preserves
	// (env, app, key) order and keeps duplicate names in one batch.
	const namespaceBatchSize = 256
	namespaces = slices.Clone(namespaces)
	slices.SortFunc(namespaces, func(a, b domain.NamespaceRef) int {
		return cmp.Or(cmp.Compare(a.Env, b.Env), cmp.Compare(a.App, b.App))
	})
	namespaces = slices.Compact(namespaces)

	var out []domain.Parameter
	var revision uint64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		rev, err := s.currentRevision(tx)
		if err != nil {
			return err
		}
		revision = rev

		for batch := range slices.Chunk(namespaces, namespaceBatchSize) {
			nsIDs, err := snapshotNamespaceIDs(tx, batch)
			if err != nil {
				return err
			}
			if len(nsIDs) == 0 {
				continue
			}
			var rows []currentParameterRow
			if err := currentParameterQuery(tx).Where("p.namespace_id IN ?", nsIDs).
				Order("n.env ASC, n.app ASC, p.name ASC").Scan(&rows).Error; err != nil {
				return err
			}
			out, err = appendCurrentParameters(tx, out, rows)
			if err != nil {
				return err
			}
		}
		return nil
	}, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	return out, revision, nil
}
