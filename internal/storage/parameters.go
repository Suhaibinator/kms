package storage

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/Suhaibinator/kms/internal/domain"
)

func loadParamLabels(tx *gorm.DB, paramID int64) (map[string]uint64, error) {
	var labels []parameterLabelModel
	if err := tx.Where("parameter_id = ?", paramID).Find(&labels).Error; err != nil {
		return nil, err
	}
	m := make(map[string]uint64, len(labels))
	for _, l := range labels {
		m[l.Label] = uint64(l.VersionNumber)
	}
	return m, nil
}

func setParamLabel(tx *gorm.DB, paramID int64, label string, version uint64) error {
	return tx.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "parameter_id"}, {Name: "label"}},
		DoUpdates: clause.AssignmentColumns([]string{"version_number"}),
	}).Omit(clause.Associations).Create(&parameterLabelModel{
		ParameterID:   paramID,
		Label:         label,
		VersionNumber: int64(version),
	}).Error
}

// PutParameter atomically upserts the parameter within its namespace, appends
// an immutable version, moves the current/previous labels, and appends a
// change-log entry. The namespace must already exist.
func (s *SQLStore) PutParameter(ctx context.Context, ref domain.Ref, value, contentType, metadata, createdBy string) (version, revision uint64, err error) {
	return s.putParameter(ctx, ref, value, contentType, metadata, createdBy, false, false)
}

// PutParameterPreservingMetadata atomically uses the existing parameter
// metadata for an update. New parameters receive the ordinary empty default.
func (s *SQLStore) PutParameterPreservingMetadata(ctx context.Context, ref domain.Ref, value, contentType, createdBy string) (version, revision uint64, err error) {
	return s.putParameter(ctx, ref, value, contentType, "", createdBy, false, true)
}

// CreateParameter atomically rejects an existing key without changing its versions or metadata.
func (s *SQLStore) CreateParameter(ctx context.Context, ref domain.Ref, value, contentType, metadata, createdBy string) (uint64, uint64, error) {
	return s.putParameter(ctx, ref, value, contentType, metadata, createdBy, true, false)
}

func (s *SQLStore) putParameter(ctx context.Context, ref domain.Ref, value, contentType, metadata, createdBy string, createOnly, preserveMetadata bool) (version, revision uint64, err error) {
	contentType = zeroOr(contentType, "string")
	metadata = zeroOr(metadata, "{}")

	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var writeErr error
		version, revision, writeErr = putParameterWithModeTx(tx, ref, value, contentType, metadata, createdBy, fmtTime(time.Now()), createOnly, preserveMetadata)
		return writeErr
	})
	if err != nil {
		return 0, 0, err
	}
	return version, revision, nil
}

// putParameterTx is the single implementation used by ordinary writes and
// parameter-only defaults imports. The caller owns the surrounding
// transaction, which lets a defaults import commit every version and change
// log row atomically.
func putParameterTx(tx *gorm.DB, ref domain.Ref, value, contentType, metadata, createdBy, now string) (version, revision uint64, err error) {
	return putParameterWithModeTx(tx, ref, value, contentType, metadata, createdBy, now, false, false)
}

func putParameterWithModeTx(tx *gorm.DB, ref domain.Ref, value, contentType, metadata, createdBy, now string, createOnly, preserveMetadata bool) (version, revision uint64, err error) {
	nsID, err := resolveNamespaceID(tx, ref.NS)
	if err != nil {
		return 0, 0, err
	}
	var p parameterModel
	e := tx.Where("namespace_id = ? AND name = ?", nsID, ref.Key).First(&p).Error
	switch {
	case errors.Is(e, gorm.ErrRecordNotFound):
		p = parameterModel{NamespaceID: nsID, Name: ref.Key, ContentType: contentType, MetadataJSON: metadata, CreatedAt: now, UpdatedAt: now}
		if err := tx.Omit(clause.Associations).Create(&p).Error; err != nil {
			return 0, 0, err
		}
	case e != nil:
		return 0, 0, e
	default:
		if createOnly {
			return 0, 0, domain.Errorf(domain.ErrAlreadyExists, "parameter %s", ref)
		}
		if preserveMetadata {
			metadata = p.MetadataJSON
		}
		if err := tx.Model(&parameterModel{}).Where("id = ?", p.ID).Updates(map[string]any{
			"content_type": contentType, "metadata_json": metadata, "updated_at": now,
		}).Error; err != nil {
			return 0, 0, err
		}
	}

	var maxVer int64
	if err := tx.Model(&parameterVersionModel{}).Where("parameter_id = ?", p.ID).
		Select("COALESCE(MAX(version_number), 0)").Scan(&maxVer).Error; err != nil {
		return 0, 0, err
	}
	newVer := uint64(maxVer) + 1
	pv := parameterVersionModel{
		ParameterID: p.ID, VersionNumber: int64(newVer), Value: value,
		ContentType: contentType, State: domain.StateEnabled, CreatedBy: createdBy,
		CreatedAt: now, MetadataJSON: metadata,
	}
	if err := tx.Omit(clause.Associations).Create(&pv).Error; err != nil {
		return 0, 0, err
	}
	labels, err := loadParamLabels(tx, p.ID)
	if err != nil {
		return 0, 0, err
	}
	if err := setParamLabel(tx, p.ID, domain.LabelCurrent, newVer); err != nil {
		return 0, 0, err
	}
	if oldCur, ok := labels[domain.LabelCurrent]; ok && oldCur != newVer {
		if err := setParamLabel(tx, p.ID, domain.LabelPrevious, oldCur); err != nil {
			return 0, 0, err
		}
	}
	val := value
	rev, err := appendChange(tx, &changeLogModel{
		ResourceType: domain.ResourceParameter, Env: ref.NS.Env, App: ref.NS.App,
		Key: ref.Key, ChangeType: domain.ChangePut, Value: &val,
		ContentType: contentType, VersionNumber: int64(newVer),
		Label: domain.LabelCurrent, CreatedAt: now,
	})
	if err != nil {
		return 0, 0, err
	}
	return newVer, rev, nil
}

// resolveParamVersion returns the version number selected by version (>0) or
// label (default "current").
func resolveParamVersion(tx *gorm.DB, ref domain.Ref, paramID int64, version uint64, label string) (uint64, error) {
	if version > 0 {
		return version, nil
	}
	if label == "" {
		label = domain.LabelCurrent
	}
	var lm parameterLabelModel
	if err := tx.Where("parameter_id = ? AND label = ?", paramID, label).First(&lm).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return 0, domain.Errorf(domain.ErrNotFound, "parameter %s label %q", ref, label)
		}
		return 0, err
	}
	return uint64(lm.VersionNumber), nil
}

// findParameter resolves a parameter row from its ref, returning ErrNotFound
// (naming the ref) when the namespace or the parameter is absent.
func (s *SQLStore) findParameter(db *gorm.DB, ref domain.Ref) (parameterModel, error) {
	nsID, err := resolveNamespaceID(db, ref.NS)
	if err != nil {
		return parameterModel{}, err
	}
	var p parameterModel
	if err := db.Where("namespace_id = ? AND name = ?", nsID, ref.Key).First(&p).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return parameterModel{}, domain.Errorf(domain.ErrNotFound, "parameter %s", ref)
		}
		return parameterModel{}, err
	}
	return p, nil
}

// GetParameter resolves version (>0) or label (default "current").
func (s *SQLStore) GetParameter(ctx context.Context, ref domain.Ref, version uint64, label string) (domain.Parameter, error) {
	var out domain.Parameter
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		p, err := s.findParameter(tx, ref)
		if err != nil {
			return err
		}
		ver, err := resolveParamVersion(tx, ref, p.ID, version, label)
		if err != nil {
			return err
		}
		var pv parameterVersionModel
		if err := tx.Where("parameter_id = ? AND version_number = ?", p.ID, ver).First(&pv).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return domain.Errorf(domain.ErrNotFound, "parameter %s version %d", ref, ver)
			}
			return err
		}
		labels, err := loadParamLabels(tx, p.ID)
		if err != nil {
			return err
		}
		out = domain.Parameter{
			Ref: ref, Value: pv.Value, ContentType: pv.ContentType, Version: ver,
			Metadata: pv.MetadataJSON, CreatedBy: pv.CreatedBy,
			CreatedAt: parseTime(pv.CreatedAt), Labels: labels,
		}
		return nil
	}, &sql.TxOptions{ReadOnly: true})
	return out, err
}

// GetParameterInfo returns parameter-level metadata plus version history.
func (s *SQLStore) GetParameterInfo(ctx context.Context, ref domain.Ref) (domain.ParameterInfo, error) {
	var out domain.ParameterInfo
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		p, err := s.findParameter(tx, ref)
		if err != nil {
			return err
		}
		var vers []parameterVersionModel
		if err := tx.Where("parameter_id = ?", p.ID).Order("version_number ASC").Find(&vers).Error; err != nil {
			return err
		}
		labels, err := loadParamLabels(tx, p.ID)
		if err != nil {
			return err
		}
		vinfos := make([]domain.ParameterVersionInfo, 0, len(vers))
		for _, v := range vers {
			vinfos = append(vinfos, domain.ParameterVersionInfo{
				Version: uint64(v.VersionNumber), ContentType: v.ContentType, State: v.State,
				CreatedBy: v.CreatedBy, CreatedAt: parseTime(v.CreatedAt), Metadata: v.MetadataJSON,
			})
		}
		out = domain.ParameterInfo{
			Ref: ref, ContentType: p.ContentType, Metadata: p.MetadataJSON,
			CreatedAt: parseTime(p.CreatedAt), UpdatedAt: parseTime(p.UpdatedAt), Labels: labels, Versions: vinfos,
		}
		return nil
	}, &sql.TxOptions{ReadOnly: true})
	return out, err
}

type currentParameterRow struct {
	ID          int64
	Env         string
	App         string
	Key         string
	Value       string
	ContentType string
	Version     int64
	Metadata    string
	CreatedBy   string
	CreatedAt   string
}

// Resolve current versions before pagination. The inner joins omit parameters
// missing their current label or version, just as in a subscription snapshot.
func currentParameterQuery(tx *gorm.DB) *gorm.DB {
	return tx.Table("parameters AS p").
		Select("p.id AS id, n.env AS env, n.app AS app, p.name AS key, "+
			"pv.value AS value, pv.content_type AS content_type, "+
			"pv.version_number AS version, pv.metadata_json AS metadata, "+
			"pv.created_by AS created_by, pv.created_at AS created_at").
		Joins("JOIN namespaces n ON n.id = p.namespace_id").
		Joins("JOIN parameter_labels pl ON pl.parameter_id = p.id AND pl.label = ?", domain.LabelCurrent).
		Joins("JOIN parameter_versions pv ON pv.parameter_id = p.id AND pv.version_number = pl.version_number")
}

// Fetch every label for a page in one query. Larger snapshots use bounded
// batches to stay below SQLite's limit on bound parameters in an IN clause.
func appendCurrentParameters(tx *gorm.DB, out []domain.Parameter, rows []currentParameterRow) ([]domain.Parameter, error) {
	const labelBatchSize = 1000
	out = slices.Grow(out, len(rows))
	for batch := range slices.Chunk(rows, labelBatchSize) {
		ids := make([]int64, len(batch))
		labels := make(map[int64]map[string]uint64, len(batch))
		for i, r := range batch {
			ids[i] = r.ID
			labels[r.ID] = make(map[string]uint64)
		}
		var lbls []parameterLabelModel
		if err := tx.Where("parameter_id IN ?", ids).Find(&lbls).Error; err != nil {
			return nil, err
		}
		for _, l := range lbls {
			labels[l.ParameterID][l.Label] = uint64(l.VersionNumber)
		}
		for _, r := range batch {
			out = append(out, domain.Parameter{
				Ref:         domain.Ref{NS: domain.NamespaceRef{Env: r.Env, App: r.App}, Key: r.Key},
				Value:       r.Value,
				ContentType: r.ContentType,
				Version:     uint64(r.Version),
				Metadata:    r.Metadata,
				CreatedBy:   r.CreatedBy,
				CreatedAt:   parseTime(r.CreatedAt),
				Labels:      labels[r.ID],
			})
		}
	}
	return out, nil
}

// ListParameters returns each parameter in ns matching keyPrefix at its
// "current" label, ordered by key. The namespace must exist.
func (s *SQLStore) ListParameters(ctx context.Context, ns domain.NamespaceRef, keyPrefix string, page ListPage) ([]domain.Parameter, string, error) {
	limit := clampLimit(page.Limit)
	after, err := decodeToken(page.Token)
	if err != nil {
		return nil, "", err
	}
	var out []domain.Parameter
	next := ""
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		nsID, err := resolveNamespaceID(tx, ns)
		if err != nil {
			return err
		}
		q := currentParameterQuery(tx).Where("p.namespace_id = ?", nsID)
		if after != "" {
			q = q.Where("p.name > ?", after)
		}
		q = applyKeyPrefix(q, "p.name", keyPrefix)
		var rows []currentParameterRow
		if err := q.Order("p.name ASC").Limit(limit + 1).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			next = encodeToken(rows[len(rows)-1].Key)
		}
		out, err = appendCurrentParameters(tx, []domain.Parameter{}, rows)
		return err
	}, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, "", err
	}
	return out, next, nil
}

// DeleteParameter removes the parameter and all versions and appends a
// change-log entry.
func (s *SQLStore) DeleteParameter(ctx context.Context, ref domain.Ref) (uint64, error) {
	var revision uint64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		rev, err := s.deleteParameterTx(tx, ref)
		if err != nil {
			return err
		}
		revision = rev
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revision, nil
}

// deleteParameterTx is the parameter removal itself, scoped to the caller's
// open transaction so DeleteWithAudit can commit it together with its audit row.
func (s *SQLStore) deleteParameterTx(tx *gorm.DB, ref domain.Ref) (uint64, error) {
	p, err := s.findParameter(tx, ref)
	if err != nil {
		return 0, err
	}
	if err := rejectProtectedReleaseReference(tx, ref, domain.ReleaseEntryParameter, 0); err != nil {
		return 0, err
	}
	if err := tx.Where("parameter_id = ?", p.ID).Delete(&parameterLabelModel{}).Error; err != nil {
		return 0, err
	}
	if err := tx.Where("parameter_id = ?", p.ID).Delete(&parameterVersionModel{}).Error; err != nil {
		return 0, err
	}
	if err := tx.Delete(&parameterModel{}, p.ID).Error; err != nil {
		return 0, err
	}
	return appendChange(tx, &changeLogModel{
		ResourceType: domain.ResourceParameter,
		Env:          ref.NS.Env,
		App:          ref.NS.App,
		Key:          ref.Key,
		ChangeType:   domain.ChangeDelete,
	})
}
