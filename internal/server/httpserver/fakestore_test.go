package httpserver

import (
	"context"
	"encoding/json/v2"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Suhaibinator/kms/internal/crypto"
	"github.com/Suhaibinator/kms/internal/domain"
	"github.com/Suhaibinator/kms/internal/storage"
)

// fakeStore is an in-memory storage.Store used to drive a real core.Service in
// the HTTP handler tests. Resources are addressed by domain.Ref (namespace +
// key). It implements just enough behavior (versions, labels, revisions,
// namespace gating, client certs) to exercise every endpoint; watch replay and
// KEK rotation are stubbed.
type fakeStore struct {
	mu       sync.Mutex
	revision uint64
	pingErr  error
	auditErr error
	// purgeResultErr is a test seam for post-commit cleanup failures. Purge
	// still applies its logical mutation before returning this error.
	purgeResultErr error
	params         map[string]*fakeParam        // by refKey
	secrets        map[string]*fakeSecret       // by refKey
	namespaces     map[string]*domain.Namespace // by nsKey
	nsOrder        []string                     // nsKeys in insertion order
	policies       map[string]domain.Policy
	identities     map[string]*fakeIdentity // by name
	byToken        map[string]string        // token-hash hex -> identity name
	certs          map[string]string        // serial -> identity name
	caKeys         []storage.CAKeyRecord
	audit          []domain.AuditEvent
	keys           []domain.KeyMetadata
	nextID         int64
}

type fakeParam struct {
	ref         domain.Ref
	contentType string
	metadata    string
	createdAt   time.Time
	updatedAt   time.Time
	next        uint64
	labels      map[string]uint64
	versions    map[uint64]domain.Parameter
}

type fakeSecret struct {
	rec      storage.SecretRecord
	next     uint64
	versions map[uint64]storage.SecretVersionRecord
}

type fakeIdentity struct {
	id    domain.Identity
	certs []domain.IdentityCert
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		params:     map[string]*fakeParam{},
		secrets:    map[string]*fakeSecret{},
		namespaces: map[string]*domain.Namespace{},
		policies:   map[string]domain.Policy{},
		identities: map[string]*fakeIdentity{},
		byToken:    map[string]string{},
		certs:      map[string]string{},
	}
}

func refKey(r domain.Ref) string         { return r.NS.Env + "\x00" + r.NS.App + "\x00" + r.Key }
func nsKey(n domain.NamespaceRef) string { return n.Env + "\x00" + n.App }

func hexKey(b []byte) string {
	const hexdigits = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(hexdigits[c>>4])
		sb.WriteByte(hexdigits[c&0x0f])
	}
	return sb.String()
}

func (s *fakeStore) bump() uint64 { s.revision++; return s.revision }

// requireNS reports ErrNotFound when the namespace has not been created, matching
// the real store's foreign-key discipline (caller holds mu).
func (s *fakeStore) requireNS(ns domain.NamespaceRef) error {
	if _, ok := s.namespaces[nsKey(ns)]; !ok {
		return domain.Errorf(domain.ErrNotFound, "namespace %s", ns)
	}
	return nil
}

// --- lifecycle -------------------------------------------------------------

func (s *fakeStore) Ping(context.Context) error           { return s.pingErr }
func (s *fakeStore) Close() error                         { return nil }
func (s *fakeStore) Backup(context.Context, string) error { return nil }

// --- key metadata ----------------------------------------------------------

func (s *fakeStore) InsertKeyMetadata(_ context.Context, km domain.KeyMetadata) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, km)
	return nil
}

func (s *fakeStore) GetKeyMetadata(_ context.Context, id string) (domain.KeyMetadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.ID == id {
			return k, nil
		}
	}
	return domain.KeyMetadata{}, domain.ErrNotFound
}

func (s *fakeStore) ListKeyMetadata(context.Context) ([]domain.KeyMetadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.KeyMetadata, len(s.keys))
	copy(out, s.keys)
	return out, nil
}

func (s *fakeStore) ActiveKeyMetadata(context.Context) (domain.KeyMetadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.State == domain.KeyStateActive {
			return k, nil
		}
	}
	return domain.KeyMetadata{}, domain.ErrNotFound
}

func (s *fakeStore) SetKeyState(context.Context, string, string) error { return nil }

func (s *fakeStore) RotateKEK(context.Context, domain.KeyMetadata,
	func(storage.SecretVersionRecord) ([]byte, error),
	func(storage.CAKeyRecord) ([]byte, error)) (int, int, error) {
	return 0, 0, nil
}

// --- namespaces ------------------------------------------------------------

func (s *fakeStore) CreateNamespace(_ context.Context, ns domain.Namespace) (domain.Namespace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := nsKey(ns.NamespaceRef)
	if _, ok := s.namespaces[k]; ok {
		return domain.Namespace{}, domain.Errorf(domain.ErrAlreadyExists, "namespace %s", ns.NamespaceRef)
	}
	cp := ns
	s.nextID++
	cp.ID = s.nextID
	s.namespaces[k] = &cp
	s.nsOrder = append(s.nsOrder, k)
	return cp, nil
}

func (s *fakeStore) GetNamespace(_ context.Context, ref domain.NamespaceRef) (domain.Namespace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ns, ok := s.namespaces[nsKey(ref)]
	if !ok {
		return domain.Namespace{}, domain.Errorf(domain.ErrNotFound, "namespace %s", ref)
	}
	return s.withCounts(*ns), nil
}

func (s *fakeStore) UpdateNamespace(_ context.Context, ref domain.NamespaceRef, description string, methods []domain.AuthMethod) (domain.Namespace, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ns, ok := s.namespaces[nsKey(ref)]
	if !ok {
		return domain.Namespace{}, domain.Errorf(domain.ErrNotFound, "namespace %s", ref)
	}
	ns.Description = description
	ns.AllowedAuthMethods = methods
	return s.withCounts(*ns), nil
}

func (s *fakeStore) DeleteNamespace(_ context.Context, ref domain.NamespaceRef) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := nsKey(ref)
	if _, ok := s.namespaces[k]; !ok {
		return domain.Errorf(domain.ErrNotFound, "namespace %s", ref)
	}
	for _, p := range s.params {
		if nsKey(p.ref.NS) == k {
			return domain.Errorf(domain.ErrFailedPrecondition, "namespace %s is not empty", ref)
		}
	}
	for _, sec := range s.secrets {
		if nsKey(sec.rec.Ref.NS) == k {
			return domain.Errorf(domain.ErrFailedPrecondition, "namespace %s is not empty", ref)
		}
	}
	for _, fi := range s.identities {
		if fi.id.Namespace != nil && nsKey(*fi.id.Namespace) == k {
			return domain.Errorf(domain.ErrFailedPrecondition, "namespace %s has bound identities", ref)
		}
	}
	delete(s.namespaces, k)
	for i, o := range s.nsOrder {
		if o == k {
			s.nsOrder = append(s.nsOrder[:i], s.nsOrder[i+1:]...)
			break
		}
	}
	return nil
}

func (s *fakeStore) ListNamespaces(_ context.Context, _ storage.ListPage) ([]domain.Namespace, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.Namespace, 0, len(s.namespaces))
	for _, ns := range s.namespaces {
		out = append(out, s.withCounts(*ns))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Env != out[j].Env {
			return out[i].Env < out[j].Env
		}
		return out[i].App < out[j].App
	})
	return out, "", nil
}

// withCounts fills ParameterCount/SecretCount from the current maps (caller
// holds mu).
func (s *fakeStore) withCounts(ns domain.Namespace) domain.Namespace {
	k := nsKey(ns.NamespaceRef)
	for _, p := range s.params {
		if nsKey(p.ref.NS) == k {
			ns.ParameterCount++
		}
	}
	for _, sec := range s.secrets {
		if nsKey(sec.rec.Ref.NS) == k {
			ns.SecretCount++
		}
	}
	return ns
}

// --- parameters ------------------------------------------------------------

func (s *fakeStore) PutParameter(_ context.Context, ref domain.Ref, value, contentType, metadata, createdBy string) (uint64, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireNS(ref.NS); err != nil {
		return 0, 0, err
	}
	k := refKey(ref)
	p := s.params[k]
	now := time.Now().UTC()
	if p == nil {
		p = &fakeParam{ref: ref, contentType: contentType, metadata: metadata, createdAt: now, labels: map[string]uint64{}, versions: map[uint64]domain.Parameter{}}
		s.params[k] = p
	}
	p.next++
	v := p.next
	p.updatedAt = now
	p.versions[v] = domain.Parameter{
		Ref: ref, Value: value, ContentType: contentType, Version: v,
		Metadata: metadata, CreatedBy: createdBy, CreatedAt: now,
	}
	if old, ok := p.labels[domain.LabelCurrent]; ok {
		p.labels[domain.LabelPrevious] = old
	}
	p.labels[domain.LabelCurrent] = v
	return v, s.bump(), nil
}

func (s *fakeStore) GetParameter(_ context.Context, ref domain.Ref, version uint64, label string) (domain.Parameter, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.params[refKey(ref)]
	if p == nil {
		return domain.Parameter{}, domain.Errorf(domain.ErrNotFound, "parameter %s", ref)
	}
	v := version
	if v == 0 {
		if label == "" {
			label = domain.LabelCurrent
		}
		lv, ok := p.labels[label]
		if !ok {
			return domain.Parameter{}, domain.Errorf(domain.ErrNotFound, "parameter %s label %s", ref, label)
		}
		v = lv
	}
	par, ok := p.versions[v]
	if !ok {
		return domain.Parameter{}, domain.Errorf(domain.ErrNotFound, "parameter %s v%d", ref, v)
	}
	par.Labels = cloneLabels(p.labels)
	return par, nil
}

func (s *fakeStore) GetParameterInfo(_ context.Context, ref domain.Ref) (domain.ParameterInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.params[refKey(ref)]
	if p == nil {
		return domain.ParameterInfo{}, domain.Errorf(domain.ErrNotFound, "parameter %s", ref)
	}
	info := domain.ParameterInfo{
		Ref: ref, ContentType: p.contentType, Metadata: p.metadata,
		CreatedAt: p.createdAt, UpdatedAt: p.updatedAt, Labels: cloneLabels(p.labels),
	}
	for v := uint64(1); v <= p.next; v++ {
		par, ok := p.versions[v]
		if !ok {
			continue
		}
		info.Versions = append(info.Versions, domain.ParameterVersionInfo{
			Version: v, ContentType: par.ContentType, State: domain.StateEnabled,
			CreatedBy: par.CreatedBy, CreatedAt: par.CreatedAt, Metadata: par.Metadata,
		})
	}
	return info, nil
}

func (s *fakeStore) ListParameters(_ context.Context, ns domain.NamespaceRef, keyPrefix string, _ storage.ListPage) ([]domain.Parameter, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.Parameter
	for _, p := range s.params {
		if p.ref.NS != ns || !keyHasPrefix(p.ref.Key, keyPrefix) {
			continue
		}
		cur := p.labels[domain.LabelCurrent]
		par := p.versions[cur]
		par.Labels = cloneLabels(p.labels)
		out = append(out, par)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref.Key < out[j].Ref.Key })
	return out, "", nil
}

func (s *fakeStore) DeleteParameter(_ context.Context, ref domain.Ref) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := refKey(ref)
	if _, ok := s.params[k]; !ok {
		return 0, domain.Errorf(domain.ErrNotFound, "parameter %s", ref)
	}
	delete(s.params, k)
	return s.bump(), nil
}

// --- secrets ---------------------------------------------------------------

func validateFakeSecretPayload(bound bool, payload storage.EncryptedPayload) error {
	if bound {
		if payload.WrapMode != domain.WrapModeBindingKey || len(payload.BindingKeySalt) != crypto.BindingKeySaltSize {
			return domain.Errorf(domain.ErrFailedPrecondition, "invalid bound secret payload")
		}
		return nil
	}
	if payload.WrapMode != domain.WrapModeStandard || len(payload.BindingKeySalt) != 0 {
		return domain.Errorf(domain.ErrFailedPrecondition, "invalid unbound secret payload")
	}
	return nil
}

func (s *fakeStore) CreateSecretVersion(_ context.Context, p storage.CreateSecretParams) (uint64, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireNS(p.Ref.NS); err != nil {
		return 0, 0, err
	}
	k := refKey(p.Ref)
	sec := s.secrets[k]
	now := time.Now().UTC()
	v := uint64(1)
	if sec != nil {
		v = sec.next + 1
	}
	payload, err := p.Encrypt(v)
	if err != nil {
		return 0, 0, err
	}
	if err := validateFakeSecretPayload(p.Bound, payload); err != nil {
		return 0, 0, err
	}
	if sec == nil {
		s.nextID++
		sec = &fakeSecret{
			rec: storage.SecretRecord{
				ID: s.nextID, Ref: p.Ref, Bound: p.Bound,
				ContentType: p.ContentType, Metadata: p.Metadata,
				CreatedAt: now, Labels: map[string]uint64{},
			},
			versions: map[uint64]storage.SecretVersionRecord{},
		}
		s.secrets[k] = sec
	}
	sec.next = v
	sec.versions[v] = storage.SecretVersionRecord{
		ID: int64(v), SecretID: sec.rec.ID, Version: v,
		ContentType: p.ContentType, Bound: p.Bound,

		Ciphertext: payload.Ciphertext, EncryptedDEK: payload.EncryptedDEK,
		KEKID: payload.KEKID, WrapMode: payload.WrapMode, BindingKeySalt: payload.BindingKeySalt,
		Algorithm: payload.Algorithm, Nonce: payload.Nonce, AAD: payload.AAD,
		State: domain.StateEnabled, CreatedBy: p.CreatedBy, CreatedAt: now, ExpiresAt: p.ExpiresAt,
		Metadata: p.Metadata,
	}
	sec.rec.ContentType = p.ContentType
	sec.rec.Bound = p.Bound
	sec.rec.Metadata = p.Metadata
	sec.rec.UpdatedAt = now
	if old, ok := sec.rec.Labels[domain.LabelCurrent]; ok {
		sec.rec.Labels[domain.LabelPrevious] = old
	}
	sec.rec.Labels[domain.LabelCurrent] = v
	return v, s.bump(), nil
}

func (s *fakeStore) GetSecretRecord(_ context.Context, ref domain.Ref) (storage.SecretRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return storage.SecretRecord{}, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	return cloneSecretRecord(sec.rec), nil
}

func (s *fakeStore) GetSecretVersion(_ context.Context, ref domain.Ref, version uint64, label string) (storage.SecretRecord, storage.SecretVersionRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return storage.SecretRecord{}, storage.SecretVersionRecord{}, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	v := version
	if v == 0 {
		if label == "" {
			label = domain.LabelCurrent
		}
		lv, ok := sec.rec.Labels[label]
		if !ok {
			return storage.SecretRecord{}, storage.SecretVersionRecord{}, domain.Errorf(domain.ErrNotFound, "secret %s label %s", ref, label)
		}
		v = lv
	}
	ver, ok := sec.versions[v]
	if !ok {
		return storage.SecretRecord{}, storage.SecretVersionRecord{}, domain.Errorf(domain.ErrNotFound, "secret %s v%d", ref, v)
	}
	return cloneSecretRecord(sec.rec), ver, nil
}

func (s *fakeStore) GetSecretInfo(_ context.Context, ref domain.Ref) (domain.Secret, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return domain.Secret{}, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	return s.secretMeta(sec), nil
}

func (s *fakeStore) GetSecretVersionInfo(ctx context.Context, ref domain.Ref, version uint64, label string) (domain.Secret, error) {
	info, err := s.GetSecretInfo(ctx, ref)
	if err != nil {
		return domain.Secret{}, err
	}
	if label != "" {
		version = info.Labels[label]
	}
	for _, candidate := range info.Versions {
		if candidate.Version == version {
			info.Bound = candidate.Bound
			info.Labels = nil
			if label != "" {
				info.Labels = map[string]uint64{label: version}
			}
			info.Versions = []domain.SecretVersionInfo{candidate}
			return info, nil
		}
	}
	return domain.Secret{}, domain.Errorf(domain.ErrNotFound, "secret %s version %d", ref, version)
}

func (s *fakeStore) ListSecrets(_ context.Context, ns domain.NamespaceRef, keyPrefix string, _ storage.ListPage) ([]domain.Secret, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.Secret
	for _, sec := range s.secrets {
		if sec.rec.Ref.NS != ns || !keyHasPrefix(sec.rec.Ref.Key, keyPrefix) {
			continue
		}
		out = append(out, s.secretMeta(sec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref.Key < out[j].Ref.Key })
	return out, "", nil
}

func (s *fakeStore) secretMeta(sec *fakeSecret) domain.Secret {
	// Bound is a live summary of the version selected by current, not of the
	// most recently written version. Derive it from the label so a promotion
	// across differently protected versions behaves like SQL storage.
	currentBound := false
	if current := sec.rec.Labels[domain.LabelCurrent]; current != 0 {
		if ver, ok := sec.versions[current]; ok {
			currentBound = ver.Bound
		}
	}
	meta := domain.Secret{
		Ref: sec.rec.Ref, ContentType: sec.rec.ContentType, Bound: currentBound,
		Metadata:  sec.rec.Metadata,
		CreatedAt: sec.rec.CreatedAt, UpdatedAt: sec.rec.UpdatedAt, Labels: cloneLabels(sec.rec.Labels),
	}
	for v := uint64(1); v <= sec.next; v++ {
		ver, ok := sec.versions[v]
		if !ok {
			continue
		}
		meta.Versions = append(meta.Versions, domain.SecretVersionInfo{
			Version: v, Bound: ver.Bound,
			State: ver.State, CreatedBy: ver.CreatedBy, CreatedAt: ver.CreatedAt,
			DestroyedAt: ver.DestroyedAt, ExpiresAt: ver.ExpiresAt, Metadata: ver.Metadata,
		})
	}
	return meta
}

func (s *fakeStore) DeleteSecret(_ context.Context, ref domain.Ref) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := refKey(ref)
	if _, ok := s.secrets[k]; !ok {
		return 0, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	delete(s.secrets, k)
	return s.bump(), nil
}

func (s *fakeStore) SetSecretVersionState(_ context.Context, ref domain.Ref, version uint64, state string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return 0, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	apply := func(v uint64) {
		ver := sec.versions[v]
		if ver.State != domain.StateDestroyed {
			ver.State = state
			sec.versions[v] = ver
		}
	}
	if version == 0 {
		for v := range sec.versions {
			apply(v)
		}
	} else {
		if _, ok := sec.versions[version]; !ok {
			return 0, domain.Errorf(domain.ErrNotFound, "secret %s v%d", ref, version)
		}
		apply(version)
	}
	return s.bump(), nil
}

func (s *fakeStore) DestroySecretVersion(_ context.Context, ref domain.Ref, version uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return 0, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	ver, ok := sec.versions[version]
	if !ok {
		return 0, domain.Errorf(domain.ErrNotFound, "secret %s v%d", ref, version)
	}
	ver.State = domain.StateDestroyed
	ver.Ciphertext, ver.EncryptedDEK, ver.Nonce = nil, nil, nil
	ver.DestroyedAt = time.Now().UTC()
	sec.versions[version] = ver
	return s.bump(), nil
}

func (s *fakeStore) PromoteSecretVersion(_ context.Context, ref domain.Ref, version uint64) (uint64, uint64, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return 0, 0, 0, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	target, ok := sec.versions[version]
	if !ok {
		return 0, 0, 0, domain.Errorf(domain.ErrNotFound, "secret %s v%d", ref, version)
	}
	prev := sec.rec.Labels[domain.LabelCurrent]
	if prev != version && prev != 0 {
		sec.rec.Labels[domain.LabelPrevious] = prev
	}
	sec.rec.Labels[domain.LabelCurrent] = version
	sec.rec.Bound = target.Bound
	return version, sec.rec.Labels[domain.LabelPrevious], s.bump(), nil
}

func cloneBindingVersion(ver storage.SecretVersionRecord) storage.SecretVersionRecord {
	ver.Ciphertext = slices.Clone(ver.Ciphertext)
	ver.EncryptedDEK = slices.Clone(ver.EncryptedDEK)
	ver.BindingKeySalt = slices.Clone(ver.BindingKeySalt)
	ver.Nonce = slices.Clone(ver.Nonce)
	return ver
}

func (s *fakeStore) resolveBindingVersion(ref domain.Ref, version uint64) (*fakeSecret, uint64, storage.SecretVersionRecord, error) {
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return nil, 0, storage.SecretVersionRecord{}, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	if version == 0 {
		version = sec.rec.Labels[domain.LabelCurrent]
	}
	ver, ok := sec.versions[version]
	if !ok || version == 0 {
		return nil, 0, storage.SecretVersionRecord{}, domain.Errorf(domain.ErrNotFound, "secret %s v%d", ref, version)
	}
	return sec, version, ver, nil
}

func (s *fakeStore) TransitionSecretVersion(_ context.Context, params storage.SecretVersionTransitionParams) (storage.SecretVersionTransitionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if params.ExpectedCurrentVersion == 0 {
		return storage.SecretVersionTransitionResult{}, domain.Errorf(domain.ErrInvalidArgument, "expected current version is required")
	}
	sec, current, source, err := s.resolveBindingVersion(params.Ref, 0)
	if err != nil {
		return storage.SecretVersionTransitionResult{}, err
	}
	if current != params.ExpectedCurrentVersion {
		return storage.SecretVersionTransitionResult{}, domain.Errorf(domain.ErrAborted, "secret current version changed")
	}
	if source.State == domain.StateDestroyed {
		return storage.SecretVersionTransitionResult{}, domain.Errorf(domain.ErrFailedPrecondition, "current secret version is destroyed")
	}
	targetBound := params.Kind != storage.SecretTransitionUnbind
	if source.Bound == targetBound && params.Kind != storage.SecretTransitionRotate {
		return storage.SecretVersionTransitionResult{}, domain.Errorf(domain.ErrFailedPrecondition, "secret version cannot change binding state")
	}
	if params.Kind == storage.SecretTransitionRotate && !source.Bound {
		return storage.SecretVersionTransitionResult{}, domain.Errorf(domain.ErrFailedPrecondition, "current secret version is not bound")
	}
	version := sec.next + 1
	payload, err := params.Encrypt(cloneBindingVersion(source), version)
	if err != nil {
		return storage.SecretVersionTransitionResult{}, err
	}
	if err := validateFakeSecretPayload(targetBound, payload); err != nil {
		return storage.SecretVersionTransitionResult{}, err
	}
	if s.auditErr != nil {
		return storage.SecretVersionTransitionResult{}, storage.ErrRequiredAuditUnavailable
	}
	now := time.Now().UTC()
	record := cloneBindingVersion(source)
	record.ID, record.Version = int64(version), version
	record.Bound, record.Ciphertext = targetBound, slices.Clone(payload.Ciphertext)
	record.EncryptedDEK, record.KEKID = slices.Clone(payload.EncryptedDEK), payload.KEKID
	record.WrapMode, record.BindingKeySalt = payload.WrapMode, slices.Clone(payload.BindingKeySalt)
	record.Algorithm, record.Nonce, record.AAD = payload.Algorithm, slices.Clone(payload.Nonce), payload.AAD
	record.CreatedBy, record.CreatedAt, record.DestroyedAt = params.CreatedBy, now, time.Time{}
	sec.next, sec.versions[version] = version, record
	sec.rec.Labels[domain.LabelPrevious], sec.rec.Labels[domain.LabelCurrent] = current, version
	sec.rec.Bound, sec.rec.ContentType, sec.rec.Metadata, sec.rec.UpdatedAt = targetBound, source.ContentType, source.Metadata, now
	eventType := "secret.bind"
	switch params.Kind {
	case storage.SecretTransitionUnbind:
		eventType = "secret.unbind"
	case storage.SecretTransitionRotate:
		eventType = "secret.binding_key.rotate"
	}
	revision := s.bump()
	s.appendBindingAuditLocked(eventType, params.Ref, version, []uint64{current, version}, params.Audit)
	return storage.SecretVersionTransitionResult{CurrentVersion: version, PreviousVersion: current, Revision: revision}, nil
}

func (s *fakeStore) bindingCohort(ref domain.Ref, anchor uint64, test storage.SecretBindingTestFunc) (*fakeSecret, uint64, []uint64, error) {
	sec, anchor, ver, err := s.resolveBindingVersion(ref, anchor)
	if err != nil {
		return nil, 0, nil, err
	}
	if ver.State == domain.StateDestroyed || !ver.Bound {
		return nil, 0, nil, domain.Errorf(domain.ErrFailedPrecondition, "anchor is not a live bound version")
	}
	if err := test(cloneBindingVersion(ver)); err != nil {
		return nil, 0, nil, err
	}
	affected := []uint64{anchor}
	for version := anchor - 1; version > 0; version-- {
		candidate, ok := sec.versions[version]
		if !ok || candidate.State == domain.StateDestroyed || !candidate.Bound || test(cloneBindingVersion(candidate)) != nil {
			break
		}
		affected = append(affected, version)
	}
	slices.Sort(affected)
	for version := anchor + 1; version > anchor; version++ {
		candidate, ok := sec.versions[version]
		if !ok || candidate.State == domain.StateDestroyed || !candidate.Bound || test(cloneBindingVersion(candidate)) != nil {
			break
		}
		affected = append(affected, version)
	}
	return sec, anchor, affected, nil
}

func validFakeBindingGuard(guard storage.SecretBindingCASGuard) error {
	if guard.ExpectedRevision == 0 || len(guard.ExpectedAffectedVersions) == 0 || !slices.IsSorted(guard.ExpectedAffectedVersions) {
		return domain.Errorf(domain.ErrInvalidArgument, "preview guard is invalid")
	}
	for i, version := range guard.ExpectedAffectedVersions {
		if version == 0 || i > 0 && version == guard.ExpectedAffectedVersions[i-1] {
			return domain.Errorf(domain.ErrInvalidArgument, "preview guard is invalid")
		}
	}
	return nil
}

func (s *fakeStore) PreviewSecretBindingCohort(_ context.Context, ref domain.Ref, anchor uint64, test storage.SecretBindingTestFunc) (storage.SecretBindingResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, anchor, affected, err := s.bindingCohort(ref, anchor, test)
	if err != nil {
		return storage.SecretBindingResult{}, err
	}
	return storage.SecretBindingResult{AnchorVersion: anchor, AffectedVersions: affected, Revision: s.revision}, nil
}

func (s *fakeStore) appendBindingAuditLocked(eventType string, ref domain.Ref, anchor uint64, affected []uint64, audit storage.SecretBindingAudit) {
	metadata, _ := json.Marshal(affected)
	namespaceID := int64(0)
	if namespace := s.namespaces[nsKey(ref.NS)]; namespace != nil {
		namespaceID = namespace.ID
	}
	createdAt := audit.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	s.nextID++
	s.audit = append(s.audit, domain.AuditEvent{
		ID: s.nextID, EventType: eventType, ActorIdentity: audit.ActorIdentity,
		ActorType: audit.ActorType, ResourceType: domain.ResourceSecret,
		ResourceNamespaceID: namespaceID, ResourceEnv: ref.NS.Env, ResourceApp: ref.NS.App,
		ResourceKey: ref.Key, ResourceVersion: anchor, Decision: "allow",
		SourceIP: audit.SourceIP, UserAgent: audit.UserAgent, RequestID: audit.RequestID,
		CreatedAt: createdAt, Metadata: `{"affected_versions":` + string(metadata) + `}`,
	})
}

func (s *fakeStore) PurgeSecretBindingCohort(_ context.Context, ref domain.Ref, anchor uint64, guard storage.SecretBindingCASGuard, test storage.SecretBindingTestFunc, audit storage.SecretBindingPurgeAudit) (storage.SecretBindingResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := validFakeBindingGuard(guard); err != nil {
		return storage.SecretBindingResult{}, err
	}
	sec, anchor, affected, err := s.bindingCohort(ref, anchor, test)
	if err != nil {
		return storage.SecretBindingResult{}, err
	}
	if guard.ExpectedRevision != s.revision || !slices.Equal(guard.ExpectedAffectedVersions, affected) {
		return storage.SecretBindingResult{}, domain.Errorf(domain.ErrAborted, "secret version set changed")
	}
	if s.auditErr != nil {
		return storage.SecretBindingResult{}, storage.ErrRequiredAuditUnavailable
	}
	now := time.Now().UTC()
	for _, version := range affected {
		ver := sec.versions[version]
		ver.ContentType, ver.Metadata, ver.KEKID, ver.WrapMode, ver.Algorithm, ver.AAD = "", "", "", "", "", ""
		ver.Ciphertext, ver.EncryptedDEK, ver.BindingKeySalt, ver.Nonce = nil, nil, nil, nil
		ver.Bound = false
		ver.ExpiresAt = time.Time{}
		ver.State, ver.DestroyedAt = domain.StateDestroyed, now
		sec.versions[version] = ver
	}
	if slices.Contains(affected, sec.rec.Labels[domain.LabelCurrent]) {
		sec.rec.Bound = false
		sec.rec.ContentType = ""
		sec.rec.Metadata = ""
	}
	sec.rec.UpdatedAt = now
	revision := s.bump()
	s.appendBindingAuditLocked("secret.binding_cohort.purge", ref, anchor, affected, audit)
	result := storage.SecretBindingResult{AnchorVersion: anchor, AffectedVersions: affected, Revision: revision}
	if s.purgeResultErr != nil {
		return result, s.purgeResultErr
	}
	return result, nil
}

func (s *fakeStore) PreviewSecretUnboundVersions(_ context.Context, ref domain.Ref) (storage.SecretVersionSetResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return storage.SecretVersionSetResult{}, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	affected := make([]uint64, 0)
	for version, record := range sec.versions {
		if record.State != domain.StateDestroyed && !record.Bound {
			affected = append(affected, version)
		}
	}
	slices.Sort(affected)
	if len(affected) == 0 {
		return storage.SecretVersionSetResult{}, domain.Errorf(domain.ErrFailedPrecondition, "secret has no unbound versions")
	}
	return storage.SecretVersionSetResult{AffectedVersions: affected, Revision: s.revision}, nil
}

func (s *fakeStore) PurgeSecretUnboundVersions(_ context.Context, ref domain.Ref, expectedRevision uint64, expectedAffected []uint64, audit storage.SecretBindingPurgeAudit) (storage.SecretVersionSetResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec := s.secrets[refKey(ref)]
	if sec == nil {
		return storage.SecretVersionSetResult{}, domain.Errorf(domain.ErrNotFound, "secret %s", ref)
	}
	affected := make([]uint64, 0)
	for version, record := range sec.versions {
		if record.State != domain.StateDestroyed && !record.Bound {
			affected = append(affected, version)
		}
	}
	slices.Sort(affected)
	if expectedRevision == 0 || len(expectedAffected) == 0 {
		return storage.SecretVersionSetResult{}, domain.Errorf(domain.ErrInvalidArgument, "exact preview guard is required")
	}
	if expectedRevision != s.revision || !slices.Equal(expectedAffected, affected) {
		return storage.SecretVersionSetResult{}, domain.Errorf(domain.ErrAborted, "secret version set changed")
	}
	if s.auditErr != nil {
		return storage.SecretVersionSetResult{}, storage.ErrRequiredAuditUnavailable
	}
	now := time.Now().UTC()
	for _, version := range affected {
		record := sec.versions[version]
		record.ContentType, record.Metadata, record.KEKID, record.WrapMode, record.Algorithm, record.AAD = "", "", "", "", "", ""
		record.Ciphertext, record.EncryptedDEK, record.BindingKeySalt, record.Nonce = nil, nil, nil, nil
		record.Bound = false
		record.ExpiresAt, record.State, record.DestroyedAt = time.Time{}, domain.StateDestroyed, now
		sec.versions[version] = record
	}
	if slices.Contains(affected, sec.rec.Labels[domain.LabelCurrent]) {
		sec.rec.Bound, sec.rec.ContentType, sec.rec.Metadata = false, "", ""
	}
	sec.rec.UpdatedAt = now
	revision := s.bump()
	s.appendBindingAuditLocked("secret.unbound_versions.purge", ref, affected[0], affected, audit)
	result := storage.SecretVersionSetResult{AffectedVersions: affected, Revision: revision}
	if s.purgeResultErr != nil {
		return result, s.purgeResultErr
	}
	return result, nil
}

func (s *fakeStore) setPurgeResultErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeResultErr = err
}

// --- identities ------------------------------------------------------------

func (s *fakeStore) CreateIdentity(_ context.Context, params storage.CreateIdentityParams) (domain.Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := params.Validate(); err != nil {
		return domain.Identity{}, err
	}
	if _, ok := s.identities[params.Name]; ok {
		return domain.Identity{}, domain.Errorf(domain.ErrAlreadyExists, "identity %s", params.Name)
	}
	if params.Namespace != nil {
		if _, ok := s.namespaces[nsKey(*params.Namespace)]; !ok {
			return domain.Identity{}, domain.Errorf(domain.ErrNotFound, "namespace %s", *params.Namespace)
		}
	}
	if params.Cert != nil {
		if _, exists := s.certs[params.Cert.Serial]; exists {
			return domain.Identity{}, domain.Errorf(domain.ErrAlreadyExists, "certificate %s", params.Cert.Serial)
		}
	}
	if params.Audit != nil && s.appendAuditLocked(*params.Audit) != nil {
		return domain.Identity{}, storage.ErrRequiredAuditUnavailable
	}
	s.nextID++
	fi := &fakeIdentity{id: domain.Identity{
		ID: s.nextID, Name: params.Name, Kind: params.Kind, CreatedAt: time.Now().UTC(),
		Namespace: params.Namespace, HasToken: params.TokenHash != nil,
		ExternalMTLS: params.ExternalMTLS,
	}}
	s.identities[params.Name] = fi
	if params.TokenHash != nil {
		s.byToken[hexKey(params.TokenHash)] = params.Name
	}
	if params.Cert != nil {
		fi.certs = append(fi.certs, *params.Cert)
		s.certs[params.Cert.Serial] = params.Name
	}
	return fi.id, nil
}

func (s *fakeStore) GetIdentityByTokenHash(_ context.Context, tokenHash []byte) (domain.Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, ok := s.byToken[hexKey(tokenHash)]
	if !ok {
		return domain.Identity{}, domain.Errorf(domain.ErrNotFound, "identity")
	}
	// Hot auth path: namespace binding + has_token, but no cert summaries.
	return s.identities[name].id, nil
}

func (s *fakeStore) GetIdentityForAuth(_ context.Context, name string) (domain.Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, ok := s.identities[name]
	if !ok {
		return domain.Identity{}, domain.Errorf(domain.ErrNotFound, "identity %s", name)
	}
	return fi.id, nil
}

func (s *fakeStore) GetIdentityByName(_ context.Context, name string) (domain.Identity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, ok := s.identities[name]
	if !ok {
		return domain.Identity{}, domain.Errorf(domain.ErrNotFound, "identity %s", name)
	}
	id := fi.id
	id.Certs = append([]domain.IdentityCert(nil), fi.certs...)
	return id, nil
}

func (s *fakeStore) ListIdentities(_ context.Context, _ storage.ListPage) ([]domain.Identity, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.Identity, 0, len(s.identities))
	for _, fi := range s.identities {
		id := fi.id
		id.Certs = append([]domain.IdentityCert(nil), fi.certs...)
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, "", nil
}

func (s *fakeStore) SetIdentityDisabled(_ context.Context, name string, disabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, ok := s.identities[name]
	if !ok {
		return domain.Errorf(domain.ErrNotFound, "identity %s", name)
	}
	fi.id.Disabled = disabled
	return nil
}

func (s *fakeStore) SetIdentityExternalMTLS(_ context.Context, name string, enabled bool, audit domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, ok := s.identities[name]
	if !ok {
		return domain.ErrNotFound
	}
	if fi.id.Kind != domain.IdentityKindClient {
		return domain.ErrInvalidArgument
	}
	if err := storage.ValidateIdentityAudit(name, audit); err != nil {
		return err
	}
	if err := s.appendAuditLocked(audit); err != nil {
		return storage.ErrRequiredAuditUnavailable
	}
	fi.id.ExternalMTLS = enabled
	return nil
}

func (s *fakeStore) UpdateIdentityTokenHash(_ context.Context, name string, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, ok := s.identities[name]
	if !ok {
		return domain.Errorf(domain.ErrNotFound, "identity %s", name)
	}
	for h, n := range s.byToken {
		if n == name {
			delete(s.byToken, h)
		}
	}
	if tokenHash != nil {
		s.byToken[hexKey(tokenHash)] = name
	}
	fi.id.HasToken = tokenHash != nil
	return nil
}

// --- built-in CA / client certificates -------------------------------------

func (s *fakeStore) InsertCAKey(_ context.Context, ca storage.CAKeyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.caKeys {
		s.caKeys[i].State = domain.KeyStateRetired
	}
	s.caKeys = append(s.caKeys, ca)
	return nil
}

func (s *fakeStore) ActiveCAKey(context.Context) (storage.CAKeyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.caKeys {
		if c.State == domain.KeyStateActive {
			return c, nil
		}
	}
	return storage.CAKeyRecord{}, domain.Errorf(domain.ErrNotFound, "active CA key")
}

func (s *fakeStore) InsertIdentityCert(_ context.Context, identityName string, cert domain.IdentityCert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, ok := s.identities[identityName]
	if !ok {
		return domain.Errorf(domain.ErrNotFound, "identity %s", identityName)
	}
	fi.certs = append(fi.certs, cert)
	s.certs[cert.Serial] = identityName
	return nil
}

func (s *fakeStore) ListIdentityCerts(_ context.Context, identityName string) ([]domain.IdentityCert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, ok := s.identities[identityName]
	if !ok {
		return nil, domain.Errorf(domain.ErrNotFound, "identity %s", identityName)
	}
	return append([]domain.IdentityCert(nil), fi.certs...), nil
}

func (s *fakeStore) GetIdentityCertBySerial(_ context.Context, serial string) (storage.IdentityCertRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, ok := s.certs[serial]
	if !ok {
		return storage.IdentityCertRecord{}, domain.Errorf(domain.ErrNotFound, "certificate %s", serial)
	}
	fi := s.identities[name]
	for _, c := range fi.certs {
		if c.Serial == serial {
			return storage.IdentityCertRecord{Cert: c, IdentityName: name, IdentityDisabled: fi.id.Disabled}, nil
		}
	}
	return storage.IdentityCertRecord{}, domain.Errorf(domain.ErrNotFound, "certificate %s", serial)
}

func (s *fakeStore) RevokeIdentityCert(_ context.Context, serial string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, ok := s.certs[serial]
	if !ok {
		return domain.Errorf(domain.ErrNotFound, "certificate %s", serial)
	}
	fi := s.identities[name]
	for i := range fi.certs {
		if fi.certs[i].Serial == serial {
			if fi.certs[i].RevokedAt.IsZero() {
				fi.certs[i].RevokedAt = time.Now().UTC()
			}
			return nil
		}
	}
	return domain.Errorf(domain.ErrNotFound, "certificate %s", serial)
}

// --- policies --------------------------------------------------------------

func (s *fakeStore) CreatePolicy(_ context.Context, p domain.Policy) (domain.Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.policies[p.Name]; ok {
		return domain.Policy{}, domain.Errorf(domain.ErrAlreadyExists, "policy %s", p.Name)
	}
	s.policies[p.Name] = p
	return p, nil
}

func (s *fakeStore) UpdatePolicy(_ context.Context, p domain.Policy) (domain.Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.policies[p.Name]; !ok {
		return domain.Policy{}, domain.Errorf(domain.ErrNotFound, "policy %s", p.Name)
	}
	s.policies[p.Name] = p
	return p, nil
}

func (s *fakeStore) DeletePolicy(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.policies[name]; !ok {
		return domain.Errorf(domain.ErrNotFound, "policy %s", name)
	}
	delete(s.policies, name)
	return nil
}

func (s *fakeStore) ListPolicies(_ context.Context, _ storage.ListPage) ([]domain.Policy, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]domain.Policy, 0, len(s.policies))
	for _, p := range s.policies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, "", nil
}

func (s *fakeStore) PoliciesForSubject(_ context.Context, subject string) ([]domain.Policy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.Policy
	for _, p := range s.policies {
		if p.Subject == subject || p.Subject == "*" {
			out = append(out, p)
		}
	}
	return out, nil
}

// --- destructive mutations -------------------------------------------------

func (s *fakeStore) DeleteWithAudit(ctx context.Context, m storage.DestructiveMutation, audit domain.AuditEvent) (uint64, error) {
	var (
		revision uint64
		err      error
	)
	switch m.Kind {
	case storage.DestructiveParameter:
		revision, err = s.DeleteParameter(ctx, m.Ref)
	case storage.DestructiveSecret:
		revision, err = s.DeleteSecret(ctx, m.Ref)
	case storage.DestructiveSecretVersion:
		revision, err = s.DestroySecretVersion(ctx, m.Ref, m.Version)
	case storage.DestructiveNamespace:
		err = s.DeleteNamespace(ctx, m.Ref.NS)
	case storage.DestructivePolicy:
		err = s.DeletePolicy(ctx, m.Name)
	case storage.DestructiveApplication:
		err = domain.Errorf(domain.ErrFailedPrecondition, "application management is unavailable")
	default:
		err = domain.Errorf(domain.ErrInvalidArgument, "unknown destructive mutation kind %q", m.Kind)
	}
	if err != nil {
		return 0, err
	}
	if err := s.AppendAudit(ctx, audit); err != nil {
		return 0, storage.ErrRequiredAuditUnavailable
	}
	return revision, nil
}

// --- audit -----------------------------------------------------------------

func (s *fakeStore) AppendAudit(_ context.Context, ev domain.AuditEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.appendAuditLocked(ev)
}

func (s *fakeStore) appendAuditLocked(ev domain.AuditEvent) error {
	if s.auditErr != nil {
		return s.auditErr
	}
	s.nextID++
	ev.ID = s.nextID
	s.audit = append(s.audit, ev)
	return nil
}

func (s *fakeStore) ListAudit(_ context.Context, f domain.AuditFilter, _ storage.ListPage) ([]domain.AuditEvent, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.AuditEvent
	for _, ev := range s.audit {
		if f.Env != "" && ev.ResourceEnv != f.Env {
			continue
		}
		if f.App != "" && ev.ResourceApp != f.App {
			continue
		}
		if f.KeyPrefix != "" && !strings.HasPrefix(ev.ResourceKey, f.KeyPrefix) {
			continue
		}
		if f.ActorIdentity != "" && ev.ActorIdentity != f.ActorIdentity {
			continue
		}
		if f.EventType != "" && ev.EventType != f.EventType {
			continue
		}
		if f.Decision != "" && ev.Decision != f.Decision {
			continue
		}
		if !f.From.IsZero() && ev.CreatedAt.Before(f.From) {
			continue
		}
		if !f.To.IsZero() && ev.CreatedAt.After(f.To) {
			continue
		}
		out = append(out, ev)
	}
	return out, "", nil
}

// --- change log / revisions ------------------------------------------------

func (s *fakeStore) CurrentRevision(context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revision, nil
}

func (s *fakeStore) OldestRetainedRevision(context.Context) (uint64, error) { return 0, nil }
func (s *fakeStore) ListChangesSince(context.Context, uint64, int) ([]domain.ChangeLogEntry, error) {
	return nil, nil
}
func (s *fakeStore) PruneChangeLogThrough(context.Context, time.Duration, int, uint64) (int, error) {
	return 0, nil
}
func (s *fakeStore) SnapshotParameters(context.Context, []domain.NamespaceRef) ([]domain.Parameter, uint64, error) {
	return nil, s.revision, nil
}

// --- helpers ---------------------------------------------------------------

// keyHasPrefix reports whether key falls under keyPrefix (empty = all keys),
// matching the real store's namespace-scoped list semantics.
func keyHasPrefix(key, keyPrefix string) bool {
	if keyPrefix == "" {
		return true
	}
	return key == keyPrefix || strings.HasPrefix(key, strings.TrimSuffix(keyPrefix, "/")+"/") || strings.HasPrefix(key, keyPrefix)
}

func cloneLabels(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	maps.Copy(out, m)
	return out
}

func cloneSecretRecord(r storage.SecretRecord) storage.SecretRecord {
	r.Labels = cloneLabels(r.Labels)
	return r
}

// compile-time check that fakeStore satisfies the Store contract.
var _ storage.Store = (*fakeStore)(nil)
