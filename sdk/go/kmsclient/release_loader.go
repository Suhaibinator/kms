package kmsclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kmsv1 "github.com/Suhaibinator/kms/gen/kmsv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	ReleaseStateReceived = "received"
	ReleaseStatePrepared = "prepared"
	ReleaseStateApplied  = "applied"
	ReleaseStateRejected = "rejected"

	ReleaseRejectResolutionFailed       = "resolution_failed"
	ReleaseRejectBindingKeyUnavailable  = "binding_key_unavailable"
	ReleaseRejectVersionMismatch        = "version_mismatch"
	ReleaseRejectDigestMismatch         = "digest_mismatch"
	ReleaseRejectPrepareFailed          = "prepare_failed"
	ReleaseRejectConfigContractMismatch = "config_contract_mismatch"
	ReleaseRejectConfigDecodeFailed     = "config_decode_failed"
	ReleaseRejectConfigValidationFailed = "config_validation_failed"
	ReleaseRejectDefaultMismatch        = "default_mismatch"
	ReleaseRejectRestartRequired        = "restart_required"
	ReleaseRejectSuperseded             = "superseded"
	ReleaseRejectActiveCheck            = "active_check_failed"
	ReleaseRejectInternal               = "internal"

	defaultReleaseReconcileInterval = time.Minute
	defaultReleaseFetchConcurrency  = 16
)

// ValidateReleaseManifestFunc validates unresolved release identity and entry
// metadata before fetching any pinned resources.
type ValidateReleaseManifestFunc func(context.Context, ReleaseManifest) error

// ReleaseLoaderConfig configures a high-level configuration release loader.
type ReleaseLoaderConfig struct {
	// Name is the release name within the client's home namespace.
	Name string
	// SchemaVersion selects an exact numeric schema track. Schema version zero
	// is valid. Exactly one of SchemaVersion and SchemaSHA256 must be set.
	SchemaVersion *uint64
	// SchemaSHA256 selects a schema track by its canonical schema digest. The
	// digest is resolved once and the resulting numeric track is pinned for the
	// lifetime of the loader, including later Run calls.
	SchemaSHA256 string
	// ReconcileInterval controls fresh GetActiveRelease safety checks. It
	// defaults to one minute.
	ReconcileInterval time.Duration
	// BindingKeys contains operator-owned binding keys indexed by release alias.
	// It is defensively copied and never exposed through loader diagnostics.
	BindingKeys map[string]BindingKey
	// ValidateManifest optionally validates the immutable unresolved manifest.
	// It runs after release identity, digest, and basic entry validation, but
	// before any resource fetch.
	ValidateManifest ValidateReleaseManifestFunc
	// MaxConcurrentFetches bounds parallel pinned resource reads. Values <= 0
	// use 16; values above 256 are rejected.
	MaxConcurrentFetches int
	// InstanceID overrides the generated process-lifetime subscriber ID. It is
	// mainly useful when an application already has a stable replica identifier.
	InstanceID string
}

type releaseLoaderConfigJSON struct {
	Name                 string  `json:"name"`
	SchemaVersion        *uint64 `json:"schema_version,omitempty"`
	SchemaSHA256         string  `json:"schema_sha256,omitempty"`
	ReconcileInterval    string  `json:"reconcile_interval"`
	MaxConcurrentFetches int     `json:"max_concurrent_fetches"`
	InstanceID           string  `json:"instance_id,omitempty"`
}

func (c ReleaseLoaderConfig) safeProjection() releaseLoaderConfigJSON {
	return releaseLoaderConfigJSON{
		Name:                 c.Name,
		SchemaVersion:        c.SchemaVersion,
		SchemaSHA256:         c.SchemaSHA256,
		ReconcileInterval:    c.ReconcileInterval.String(),
		MaxConcurrentFetches: c.MaxConcurrentFetches,
		InstanceID:           c.InstanceID,
	}
}

// String omits all credential containers and callbacks.
func (c ReleaseLoaderConfig) String() string {
	schemaVersion := "<unset>"
	if c.SchemaVersion != nil {
		schemaVersion = strconv.FormatUint(*c.SchemaVersion, 10)
	}
	return fmt.Sprintf("ReleaseLoaderConfig{name=%q schema_version=%s schema_sha256=%q reconcile_interval=%s max_concurrent_fetches=%d instance_id=%q}",
		c.Name, schemaVersion, c.SchemaSHA256, c.ReconcileInterval, c.MaxConcurrentFetches, c.InstanceID)
}

func (c ReleaseLoaderConfig) GoString() string { return c.String() }

func (c ReleaseLoaderConfig) Format(f fmt.State, verb rune) {
	if verb == 'q' {
		_, _ = fmt.Fprintf(f, "%q", c.String())
		return
	}
	_, _ = io.WriteString(f, c.String())
}

func (c ReleaseLoaderConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.safeProjection())
}

func (c ReleaseLoaderConfig) MarshalJSONTo(out *jsontext.Encoder) error {
	return json.MarshalEncode(out, c.safeProjection())
}

// PreparedRelease is application-owned state built from a complete candidate.
// Commit must be infallible and should normally perform only an atomic swap.
type PreparedRelease interface {
	Commit()
	Abort()
}

// ReleaseDivergenceReporter is optionally implemented by a PreparedRelease
// that knows whether the candidate differs from the application's
// source-owned defaults. When present, the applied acknowledgement carries
// the divergence flag and field count; no field names or values are sent.
type ReleaseDivergenceReporter interface {
	ReleaseDivergence() (divergent bool, fieldCount int)
}

// PrepareReleaseFunc validates a candidate and constructs resources before it
// becomes visible. The context is canceled when a newer release supersedes the
// candidate.
type PrepareReleaseFunc func(context.Context, ReleaseSnapshot) (PreparedRelease, error)

// ReleaseLoader owns release stream reliability, exact resource resolution,
// lifecycle acknowledgements, and last-known-good behavior.
type ReleaseLoader struct {
	nextAckSequence   atomic.Uint64
	client            *Client
	cfg               ReleaseLoaderConfig
	instanceID        string
	sessionID         string
	sessionRegistered bool
	running           atomic.Bool
	lastSeen          atomic.Uint64

	ackMu         sync.Mutex
	pendingAck    map[string]*kmsv1.ReleaseAcknowledgement
	ackGeneration map[string]uint64
	dirtyAck      map[string]bool
	ackSignal     chan struct{}

	statusMu sync.RWMutex
	status   ReleaseLoaderStatus
	stats    ReleaseLoaderStats

	trackMu            sync.Mutex
	trackSchemaVersion uint64
	trackResolved      bool
}

// String exposes only non-sensitive loader identity and lifecycle state.
func (l *ReleaseLoader) String() string {
	if l == nil {
		return "ReleaseLoader<nil>"
	}
	return fmt.Sprintf("ReleaseLoader{name=%q instance_id=%q running=%t}", l.cfg.Name, l.instanceID, l.running.Load())
}

func (l *ReleaseLoader) GoString() string { return l.String() }

func (l *ReleaseLoader) Format(f fmt.State, verb rune) {
	if verb == 'q' {
		_, _ = fmt.Fprintf(f, "%q", l.String())
		return
	}
	_, _ = io.WriteString(f, l.String())
}

type releaseLoaderJSON struct {
	Name       string `json:"name"`
	InstanceID string `json:"instance_id"`
	Running    bool   `json:"running"`
}

func (l *ReleaseLoader) safeProjection() *releaseLoaderJSON {
	if l == nil {
		return nil
	}
	return &releaseLoaderJSON{Name: l.cfg.Name, InstanceID: l.instanceID, Running: l.running.Load()}
}

func (l *ReleaseLoader) MarshalJSON() ([]byte, error) {
	return json.Marshal(l.safeProjection())
}

func (l *ReleaseLoader) MarshalJSONTo(out *jsontext.Encoder) error {
	return json.MarshalEncode(out, l.safeProjection())
}

// NewReleaseLoader creates a loader. It does not contact KMS until Run.
func NewReleaseLoader(client *Client, cfg ReleaseLoaderConfig) (*ReleaseLoader, error) {
	if client == nil {
		return nil, errors.New("kmsclient: release loader requires a client")
	}
	cfg.Name = strings.TrimSpace(cfg.Name)
	cfg.SchemaSHA256 = strings.TrimSpace(cfg.SchemaSHA256)
	if cfg.Name == "" {
		return nil, errors.New("kmsclient: release loader Name is required")
	}
	if (cfg.SchemaVersion == nil) == (cfg.SchemaSHA256 == "") {
		return nil, errors.New("kmsclient: release loader requires exactly one of SchemaVersion or SchemaSHA256")
	}
	if cfg.SchemaSHA256 != "" && !validCanonicalSHA256Hex(cfg.SchemaSHA256) {
		return nil, errors.New("kmsclient: release loader SchemaSHA256 must be a lowercase SHA-256 digest")
	}
	if cfg.SchemaVersion != nil {
		version := *cfg.SchemaVersion
		cfg.SchemaVersion = &version
	}
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = defaultReleaseReconcileInterval
	}
	if cfg.MaxConcurrentFetches <= 0 {
		cfg.MaxConcurrentFetches = defaultReleaseFetchConcurrency
	}
	if cfg.MaxConcurrentFetches > 256 {
		return nil, errors.New("kmsclient: MaxConcurrentFetches must not exceed 256")
	}
	cfg.BindingKeys = maps.Clone(cfg.BindingKeys)
	instanceID := strings.TrimSpace(cfg.InstanceID)
	if instanceID == "" {
		var err error
		instanceID, err = newReleaseInstanceID()
		if err != nil {
			return nil, fmt.Errorf("kmsclient: generate release loader instance ID: %w", err)
		}
	}
	loader := &ReleaseLoader{
		client:        client,
		cfg:           cfg,
		instanceID:    instanceID,
		pendingAck:    make(map[string]*kmsv1.ReleaseAcknowledgement),
		ackGeneration: make(map[string]uint64),
		dirtyAck:      make(map[string]bool),
		ackSignal:     make(chan struct{}, 1),
		stats:         ReleaseLoaderStats{Rejected: make(map[string]uint64)},
	}
	if cfg.SchemaVersion != nil {
		loader.trackSchemaVersion = *cfg.SchemaVersion
		loader.trackResolved = true
	}
	return loader, nil
}

func (l *ReleaseLoader) resolveTrack(ctx context.Context, ns namespaceRef) (uint64, error) {
	l.trackMu.Lock()
	defer l.trackMu.Unlock()
	if l.trackResolved {
		return l.trackSchemaVersion, nil
	}
	cctx, cancel := l.client.callCtx(ctx)
	defer cancel()
	response, err := l.client.releases.ResolveReleaseSchema(cctx, &kmsv1.ResolveReleaseSchemaRequest{
		Namespace: ns.proto(), Name: l.cfg.Name, SchemaSha256: l.cfg.SchemaSHA256,
	})
	if err != nil {
		return 0, mapError(err)
	}
	if response == nil {
		return 0, errors.New("kmsclient: resolve release schema returned an empty response")
	}
	if response.GetSchemaVersion() == 0 {
		return 0, errors.New("kmsclient: resolve release schema returned schema version zero")
	}
	l.trackSchemaVersion = response.GetSchemaVersion()
	l.trackResolved = true
	return l.trackSchemaVersion, nil
}

func newReleaseInstanceID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// UUIDv4 layout, generated without adding another public dependency.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// InstanceID returns the subscriber instance ID reused across reconnects.
func (l *ReleaseLoader) InstanceID() string { return l.instanceID }

// Status returns a redacted, concurrency-safe loader status snapshot.
func (l *ReleaseLoader) Status() ReleaseLoaderStatus {
	l.statusMu.RLock()
	defer l.statusMu.RUnlock()
	return l.status
}

// Stats returns bounded counters without resource aliases or paths.
func (l *ReleaseLoader) Stats() ReleaseLoaderStats {
	l.statusMu.RLock()
	defer l.statusMu.RUnlock()
	out := l.stats
	out.Rejected = make(map[string]uint64, len(l.stats.Rejected))
	maps.Copy(out.Rejected, l.stats.Rejected)
	return out
}

type releaseCandidate struct {
	release            *kmsv1.ConfigurationRelease
	revision           uint64
	activationRevision uint64
	sessionTarget      bool
	sessionID          string
	seq                uint64
	source             releaseCandidateSource
}

type releaseCandidateSource uint8

const (
	releaseCandidateSourceActivation releaseCandidateSource = iota
	releaseCandidateSourceReconciliation
)

type releaseCandidateResult struct {
	candidate releaseCandidate
	applied   bool
	category  string
	err       error
	fatal     bool
}

type resolvedReleaseEntry struct {
	entry     ReleaseEntryMetadata
	parameter *ReleaseParameter
	secret    *Secret
}

type releaseResolutionError struct {
	category string
	err      error
}

// Run watches, resolves, prepares, and atomically applies release candidates.
// Before the first successful Commit, a non-supersession candidate failure is
// returned. After that point errors reject the candidate and the last-known-good
// release remains applied until a later candidate succeeds.
func (l *ReleaseLoader) Run(ctx context.Context, prepare PrepareReleaseFunc) error {
	if ctx == nil {
		return errors.New("kmsclient: release loader Run requires a context")
	}
	if prepare == nil {
		return errors.New("kmsclient: release loader Run requires a prepare function")
	}
	if !l.running.CompareAndSwap(false, true) {
		return errors.New("kmsclient: release loader is already running")
	}
	defer l.running.Store(false)
	// A new Run performs preparation again, so it must not inherit applied
	// evidence from a previous execution. Reconnects inside Run retain this ID.
	sessionID, err := newReleaseInstanceID()
	if err != nil {
		return fmt.Errorf("kmsclient: generate release session ID: %w", err)
	}
	l.ackMu.Lock()
	l.sessionID = sessionID
	l.sessionRegistered = false
	l.nextAckSequence.Store(0)
	l.lastSeen.Store(0)
	l.pendingAck = make(map[string]*kmsv1.ReleaseAcknowledgement)
	l.ackGeneration = make(map[string]uint64)
	l.dirtyAck = make(map[string]bool)
	l.ackMu.Unlock()
	l.statusMu.Lock()
	l.status = ReleaseLoaderStatus{}
	l.statusMu.Unlock()

	ns, bound, err := l.client.resolveNamespace(ctx)
	if err != nil {
		return fmt.Errorf("kmsclient: resolve release namespace: %w", err)
	}
	if !bound {
		return ErrNoNamespace
	}
	if _, err := l.resolveTrack(ctx, ns); err != nil {
		return fmt.Errorf("kmsclient: resolve release schema track: %w", err)
	}

	if err := l.registerSession(ctx, ns); err != nil {
		return err
	}
	initial, err := l.getActive(ctx, ns)
	haveInitial := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("kmsclient: load initial active release: %w", err)
	}
	if haveInitial {
		l.lastSeen.Store(initial.revision)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	events := make(chan releaseCandidate, 1)
	gracefulWatchStop := make(chan struct{})
	watchDone := make(chan struct{})
	watchFatal := make(chan error, 1)
	go func() {
		defer close(watchDone)
		if watchErr := l.watchLoop(runCtx, ns, events, gracefulWatchStop); watchErr != nil {
			watchFatal <- watchErr
			// The run loop may be blocked in a reconciliation read. Cancel
			// preparation and that read as soon as the watch rejects the
			// subscription, rather than waiting for the loop to receive the error.
			cancelRun()
		}
	}()
	defer func() {
		cancelRun()
		<-watchDone
	}()

	// Preparation callbacks are application code and may not return promptly
	// after cancellation. Keep exactly one callback in flight and one
	// replace-latest pending candidate so rapid activations cannot create an
	// unbounded number of goroutines or prepared resources.
	results := make(chan releaseCandidateResult, 1)
	var latestSeq uint64
	var latestCandidate releaseCandidate
	var haveLatestCandidate bool
	var retryLatestCandidate bool
	var activeCancel context.CancelFunc
	var inFlight bool
	var pending *releaseCandidate
	appliedOnce := false

	start := func(candidate releaseCandidate) {
		candidateCtx, candidateCancel := context.WithCancel(runCtx)
		activeCancel = candidateCancel
		inFlight = true
		go func() { results <- l.processCandidate(candidateCtx, ns, candidate, prepare) }()
	}

	queue := func(candidate releaseCandidate) {
		// A malformed or stale server response from another track must not cancel
		// or supersede work for the loader's pinned track.
		if !releaseHasAddress(candidate.release, ns, l.cfg.Name, l.trackSchemaVersion) {
			return
		}
		if !shouldQueueReleaseCandidate(candidate, latestCandidate, haveLatestCandidate, retryLatestCandidate) {
			return
		}
		latestSeq++
		candidate.seq = latestSeq
		latestCandidate = candidate
		haveLatestCandidate = true
		retryLatestCandidate = false
		l.observe(candidate)
		if inFlight {
			if activeCancel != nil {
				activeCancel()
			}
			copy := candidate
			pending = &copy
			return
		}
		start(candidate)
	}

	if haveInitial {
		queue(initial)
	}
	ticker := time.NewTicker(l.cfg.ReconcileInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			if activeCancel != nil {
				activeCancel()
			}
			cancelRun()
			<-watchDone
			return ctx.Err()
		case candidate := <-events:
			queue(candidate)
		case watchErr := <-watchFatal:
			return fmt.Errorf("kmsclient: release watch failed: %w", watchErr)
		case result := <-results:
			inFlight = false
			activeCancel = nil
			if result.applied {
				appliedOnce = true
			}
			if result.fatal {
				cancelRun()
				return result.err
			}
			if result.candidate.seq != latestSeq {
				if pending != nil {
					next := *pending
					pending = nil
					start(next)
				}
				continue
			}
			if result.err != nil && !appliedOnce && result.category != ReleaseRejectSuperseded {
				// An activation may have raced a startup failure before its watch
				// event reached this select loop. Fresh-read once before failing so
				// a superseded initial candidate cannot prevent startup on the new
				// authoritative release.
				fresh, freshErr := l.getActive(runCtx, ns)
				if freshErr == nil && !sameActiveCandidate(result.candidate, fresh) {
					fresh.source = releaseCandidateSourceReconciliation
					queue(fresh)
					continue
				}
				// The initial failure is about to terminate the process-facing
				// loader. Half-close the watch only after flushing lifecycle
				// acknowledgements, then wait for the server to finish the stream.
				// This preserves the rejected startup outcome instead of racing it
				// against deferred context cancellation. A broken transport is
				// bounded by the client's RPC timeout and cannot hang startup.
				close(gracefulWatchStop)
				waitForReleaseWatchStop(ctx, cancelRun, watchDone, l.client.timeout)
				return result.err
			}
			if result.err != nil && result.category != ReleaseRejectSuperseded {
				// The active release may have been rejected because of a transient
				// fetch, validation, or preparation failure. Admit the same identity
				// again only when a later reconciliation confirms it is still active;
				// duplicate activation events remain suppressed.
				retryLatestCandidate = true
			}
		case <-ticker.C:
			candidate, getErr := l.getActive(runCtx, ns)
			if getErr != nil {
				// Transport reliability is owned here: after startup, a failed
				// reconciliation never displaces the last-known-good release.
				continue
			}
			candidate.source = releaseCandidateSourceReconciliation
			queue(candidate)
		}
	}
}

func shouldQueueReleaseCandidate(candidate, latest releaseCandidate, haveLatest, retryLatest bool) bool {
	if candidate.release == nil {
		return false
	}
	if !haveLatest {
		return true
	}
	if candidate.revision < latest.revision {
		return false
	}
	if sameQueuedCandidate(candidate, latest) {
		return retryLatest && candidate.source == releaseCandidateSourceReconciliation
	}
	return true
}

func sameQueuedCandidate(a, b releaseCandidate) bool {
	return a.release != nil && b.release != nil &&
		a.revision == b.revision &&
		a.release.GetSchemaVersion() == b.release.GetSchemaVersion() &&
		a.release.GetVersion() == b.release.GetVersion() &&
		a.release.GetDigest() == b.release.GetDigest()
}

// RunTypedRelease explicitly decodes a release snapshot into T and then calls
// the application preparation function. It uses no reflection.
func RunTypedRelease[T any](
	ctx context.Context,
	loader *ReleaseLoader,
	decode func(ReleaseSnapshot) (T, error),
	prepare func(context.Context, T) (PreparedRelease, error),
) error {
	if decode == nil || prepare == nil {
		return errors.New("kmsclient: RunTypedRelease requires decode and prepare functions")
	}
	if loader == nil {
		return errors.New("kmsclient: RunTypedRelease requires a loader")
	}
	return loader.Run(ctx, func(ctx context.Context, snapshot ReleaseSnapshot) (PreparedRelease, error) {
		decoded, err := decode(snapshot)
		if err != nil {
			return nil, err
		}
		return prepare(ctx, decoded)
	})
}

func (l *ReleaseLoader) processCandidate(
	ctx context.Context,
	ns namespaceRef,
	candidate releaseCandidate,
	prepare PrepareReleaseFunc,
) releaseCandidateResult {
	started := time.Now()
	snapshot, category, err := l.resolveCandidate(ctx, ns, candidate)
	l.recordResolution(time.Since(started))
	if err != nil {
		if ctx.Err() != nil {
			category = ReleaseRejectSuperseded
		}
		l.reject(ns, candidate, category)
		return releaseCandidateResult{candidate: candidate, category: category, err: loaderCandidateError(category)}
	}
	l.setCandidateState(candidate, ReleaseStateReceived)
	l.ack(ns, candidate, ReleaseStateReceived, "")

	prepared, prepareErr := prepare(ctx, snapshot)
	if prepareErr != nil || prepared == nil {
		category = ReleaseRejectPrepareFailed
		if classifiedCategory, ok := releaseRejectionCategory(prepareErr); ok {
			category = classifiedCategory
		}
		if ctx.Err() != nil {
			category = ReleaseRejectSuperseded
		}
		l.reject(ns, candidate, category)
		return releaseCandidateResult{candidate: candidate, category: category, err: loaderCandidateError(category)}
	}

	aborted := false
	abort := func() {
		if !aborted {
			aborted = true
			prepared.Abort()
		}
	}
	if ctx.Err() != nil {
		abort()
		l.reject(ns, candidate, ReleaseRejectSuperseded)
		return releaseCandidateResult{candidate: candidate, category: ReleaseRejectSuperseded, err: loaderCandidateError(ReleaseRejectSuperseded)}
	}
	l.setCandidateState(candidate, ReleaseStatePrepared)
	l.ack(ns, candidate, ReleaseStatePrepared, "")

	active, activeErr := l.getActive(ctx, ns)
	if activeErr != nil {
		abort()
		category = ReleaseRejectActiveCheck
		if ctx.Err() != nil {
			category = ReleaseRejectSuperseded
		}
		l.reject(ns, candidate, category)
		return releaseCandidateResult{candidate: candidate, category: category, err: loaderCandidateError(category)}
	}
	if !sameActiveCandidate(candidate, active) || ctx.Err() != nil {
		abort()
		l.reject(ns, candidate, ReleaseRejectSuperseded)
		return releaseCandidateResult{candidate: candidate, category: ReleaseRejectSuperseded, err: loaderCandidateError(ReleaseRejectSuperseded)}
	}

	var commitPanic any
	func() {
		defer func() { commitPanic = recover() }()
		prepared.Commit()
	}()
	if commitPanic != nil {
		// Commit may have partially changed application state. Do not claim a
		// definitive rejected or applied lifecycle outcome; record only a local
		// fatal/internal failure and return control to the application.
		l.recordRejected(ReleaseRejectInternal)
		return releaseCandidateResult{
			candidate: candidate,
			category:  ReleaseRejectInternal,
			fatal:     true,
			err:       errors.New("kmsclient: PreparedRelease.Commit panicked; commit must be infallible"),
		}
	}

	l.recordApplied(candidate)
	var divergence ackDivergence
	if reporter, ok := prepared.(ReleaseDivergenceReporter); ok {
		divergence = divergenceFromReporter(reporter)
	}
	l.ackWithDivergence(ns, candidate, ReleaseStateApplied, "", divergence)
	return releaseCandidateResult{candidate: candidate, applied: true}
}

func sameActiveCandidate(want, got releaseCandidate) bool {
	if want.release == nil || got.release == nil {
		return false
	}
	return want.revision == got.revision &&
		want.release.GetNamespace() != nil && got.release.GetNamespace() != nil &&
		want.release.GetNamespace().GetEnv() == got.release.GetNamespace().GetEnv() &&
		want.release.GetNamespace().GetApp() == got.release.GetNamespace().GetApp() &&
		want.release.GetName() == got.release.GetName() &&
		want.release.GetSchemaVersion() == got.release.GetSchemaVersion() &&
		want.release.GetVersion() == got.release.GetVersion() &&
		want.release.GetDigest() == got.release.GetDigest()
}

type releaseRejectionCategorizer interface {
	ReleaseRejectionCategory() string
}

type releaseCandidateError struct {
	category string
}

func (e *releaseCandidateError) Error() string {
	return fmt.Sprintf("kmsclient: configuration release candidate rejected (%s)", e.category)
}

// Format keeps diagnostic formatting on the same fixed, bounded text even for
// verbs such as %+v and %#v that might otherwise reflect the wrapped cause.
func (e *releaseCandidateError) Format(f fmt.State, verb rune) {
	if verb == 'q' {
		_, _ = fmt.Fprintf(f, "%q", e.Error())
		return
	}
	_, _ = fmt.Fprint(f, e.Error())
}

// Candidate causes are deliberately discarded. Even a categorized application
// error may wrap validation text containing resolved secret material. Higher
// level APIs that promise a typed local error must preserve it independently
// rather than routing it through the loader's acknowledgement/error boundary.
func loaderCandidateError(category string) error {
	return &releaseCandidateError{category: category}
}

func releaseRejectionCategory(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	var classified releaseRejectionCategorizer
	if !errors.As(err, &classified) {
		return "", false
	}
	category := classified.ReleaseRejectionCategory()
	return category, validReleaseRejectionCategory(category)
}

func validReleaseRejectionCategory(category string) bool {
	switch category {
	case ReleaseRejectResolutionFailed,
		ReleaseRejectBindingKeyUnavailable,
		ReleaseRejectVersionMismatch,
		ReleaseRejectDigestMismatch,
		ReleaseRejectPrepareFailed,
		ReleaseRejectConfigContractMismatch,
		ReleaseRejectConfigDecodeFailed,
		ReleaseRejectConfigValidationFailed,
		ReleaseRejectDefaultMismatch,
		ReleaseRejectRestartRequired,
		ReleaseRejectSuperseded,
		ReleaseRejectActiveCheck,
		ReleaseRejectInternal:
		return true
	default:
		return false
	}
}

func (l *ReleaseLoader) resolveCandidate(ctx context.Context, ns namespaceRef, candidate releaseCandidate) (ReleaseSnapshot, string, error) {
	release := candidate.release
	if release == nil || release.GetNamespace() == nil {
		return ReleaseSnapshot{}, ReleaseRejectResolutionFailed, errors.New("empty release")
	}
	if !releaseHasAddress(release, ns, l.cfg.Name, l.trackSchemaVersion) {
		return ReleaseSnapshot{}, ReleaseRejectVersionMismatch, errors.New("release identity mismatch")
	}
	calculatedDigest, err := deterministicReleaseDigest(release)
	if err != nil || release.GetDigest() == "" || !strings.EqualFold(calculatedDigest, release.GetDigest()) {
		return ReleaseSnapshot{}, ReleaseRejectDigestMismatch, errors.New("release digest mismatch")
	}
	entries := release.GetEntries()
	if len(entries) == 0 {
		return ReleaseSnapshot{}, ReleaseRejectResolutionFailed, errors.New("release has no entries")
	}
	manifest, err := newReleaseManifest(release, candidate)
	if err != nil {
		return ReleaseSnapshot{}, ReleaseRejectResolutionFailed, err
	}
	if l.cfg.ValidateManifest != nil {
		if validateErr := l.cfg.ValidateManifest(ctx, manifest); validateErr != nil {
			category := ReleaseRejectPrepareFailed
			if classifiedCategory, ok := releaseRejectionCategory(validateErr); ok {
				category = classifiedCategory
			}
			return ReleaseSnapshot{}, category, validateErr
		}
	}
	if ctx.Err() != nil {
		return ReleaseSnapshot{}, ReleaseRejectSuperseded, ctx.Err()
	}
	jobs := make(chan *kmsv1.ConfigurationReleaseEntry)
	results := make(chan resolvedReleaseEntry, len(entries))
	errs := make(chan releaseResolutionError, len(entries))

	workerCount := min(l.cfg.MaxConcurrentFetches, max(1, len(entries)))
	var workers sync.WaitGroup
	workers.Add(workerCount)
	for range workerCount {
		go func() {
			defer workers.Done()
			for entry := range jobs {
				item, category, err := l.resolveEntry(ctx, entry)
				if err != nil {
					errs <- releaseResolutionError{category: category, err: err}
					continue
				}
				results <- item
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, entry := range entries {
			select {
			case jobs <- entry:
			case <-ctx.Done():
				return
			}
		}
	}()
	workers.Wait()
	close(results)
	close(errs)
	if ctx.Err() != nil {
		return ReleaseSnapshot{}, ReleaseRejectSuperseded, ctx.Err()
	}
	if first, ok := <-errs; ok {
		return ReleaseSnapshot{}, first.category, first.err
	}

	snapshot := ReleaseSnapshot{
		namespace:          manifest.Namespace(),
		name:               manifest.Name(),
		version:            manifest.Version(),
		activationRevision: manifest.ActivationRevision(),
		targetRevision:     manifest.TargetRevision(),
		schemaVersion:      manifest.SchemaVersion(),
		digest:             manifest.Digest(),
		metadataJSON:       manifest.MetadataJSON(),
		entries:            manifest.Entries(),
		parameters:         make(map[string]ReleaseParameter),
		secrets:            make(map[string]Secret),
	}
	for item := range results {
		if item.parameter != nil {
			snapshot.parameters[item.entry.Alias] = *item.parameter
		}
		if item.secret != nil {
			snapshot.secrets[item.entry.Alias] = cloneSecret(*item.secret)
		}
	}
	return snapshot, "", nil
}

func newReleaseManifest(release *kmsv1.ConfigurationRelease, candidate releaseCandidate) (ReleaseManifest, error) {
	if release == nil || release.GetNamespace() == nil {
		return ReleaseManifest{}, errors.New("empty release")
	}
	manifest := ReleaseManifest{
		namespace:          release.GetNamespace().GetEnv() + "/" + release.GetNamespace().GetApp(),
		name:               release.GetName(),
		version:            release.GetVersion(),
		activationRevision: candidate.fleetRevision(),
		targetRevision:     candidate.revision,
		schemaVersion:      release.GetSchemaVersion(),
		digest:             release.GetDigest(),
		metadataJSON:       release.GetMetadataJson(),
		entries:            make(map[string]ReleaseEntryMetadata, len(release.GetEntries())),
	}
	for _, entry := range release.GetEntries() {
		if entry == nil || entry.GetRef() == nil || entry.GetRef().GetNamespace() == nil ||
			entry.GetRef().GetNamespace().GetEnv() != release.GetNamespace().GetEnv() ||
			entry.GetRef().GetNamespace().GetApp() != release.GetNamespace().GetApp() {
			return ReleaseManifest{}, errors.New("release entry namespace mismatch")
		}
		metadata, err := releaseEntryMetadata(entry)
		if err != nil {
			return ReleaseManifest{}, err
		}
		if _, exists := manifest.entries[metadata.Alias]; exists {
			return ReleaseManifest{}, errors.New("duplicate release entry alias")
		}
		manifest.entries[metadata.Alias] = metadata
	}
	return manifest, nil
}

// deterministicReleaseDigest mirrors the server's immutable protobuf
// projection. Movable labels, allocated release versions, timestamps, and the
// digest field itself are deliberately excluded.
func deterministicReleaseDigest(release *kmsv1.ConfigurationRelease) (string, error) {
	if release == nil {
		return "", errors.New("empty release")
	}
	projection := &kmsv1.ConfigurationRelease{
		Namespace:     &kmsv1.NamespaceRef{Env: release.GetNamespace().GetEnv(), App: release.GetNamespace().GetApp()},
		Name:          release.GetName(),
		SchemaVersion: release.GetSchemaVersion(),
		MetadataJson:  release.GetMetadataJson(),
	}
	entries := append([]*kmsv1.ConfigurationReleaseEntry(nil), release.GetEntries()...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].GetAlias() < entries[j].GetAlias() })
	for _, entry := range entries {
		if entry == nil {
			return "", errors.New("empty release entry")
		}
		projection.Entries = append(projection.Entries, &kmsv1.ConfigurationReleaseEntry{
			Alias:           entry.GetAlias(),
			Kind:            entry.GetKind(),
			Ref:             &kmsv1.ResourceRef{Namespace: &kmsv1.NamespaceRef{Env: entry.GetRef().GetNamespace().GetEnv(), App: entry.GetRef().GetNamespace().GetApp()}, Key: entry.GetRef().GetKey()},
			Version:         entry.GetVersion(),
			ContentType:     entry.GetContentType(),
			MetadataJson:    entry.GetMetadataJson(),
			ParameterDigest: entry.GetParameterDigest(),
		})
	}
	b, err := (proto.MarshalOptions{Deterministic: true}).Marshal(projection)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func releaseEntryMetadata(entry *kmsv1.ConfigurationReleaseEntry) (ReleaseEntryMetadata, error) {
	if entry == nil || entry.GetRef() == nil || entry.GetRef().GetNamespace() == nil || entry.GetRef().GetKey() == "" || entry.GetAlias() == "" || entry.GetVersion() == 0 {
		return ReleaseEntryMetadata{}, errors.New("invalid release entry")
	}
	if entry.GetKind() != "parameter" && entry.GetKind() != "secret" {
		return ReleaseEntryMetadata{}, errors.New("unknown release entry kind")
	}
	r := refFromProto(entry.GetRef())
	return ReleaseEntryMetadata{
		Alias:           entry.GetAlias(),
		Kind:            entry.GetKind(),
		Path:            r.display(),
		Version:         entry.GetVersion(),
		ContentType:     entry.GetContentType(),
		MetadataJSON:    entry.GetMetadataJson(),
		ParameterDigest: entry.GetParameterDigest(),
	}, nil
}

func (l *ReleaseLoader) resolveEntry(ctx context.Context, entry *kmsv1.ConfigurationReleaseEntry) (resolvedReleaseEntry, string, error) {
	var out resolvedReleaseEntry
	metadata, err := releaseEntryMetadata(entry)
	if err != nil {
		return out, ReleaseRejectResolutionFailed, err
	}
	r := refFromProto(entry.GetRef())
	out.entry = metadata

	switch entry.GetKind() {
	case "parameter":
		cctx, cancel := l.client.callCtx(ctx)
		resp, err := l.client.params.GetParameter(cctx, &kmsv1.GetParameterRequest{
			Ref: entry.GetRef(), Version: entry.GetVersion(),
		})
		cancel()
		if err != nil {
			return out, ReleaseRejectResolutionFailed, mapError(err)
		}
		if resp.GetParameter() == nil {
			return out, ReleaseRejectResolutionFailed, errors.New("empty parameter response")
		}
		parameter := resp.GetParameter()
		if !sameResourceRef(parameter.GetRef(), entry.GetRef()) {
			return out, ReleaseRejectVersionMismatch, errors.New("parameter resource reference mismatch")
		}
		if parameter.GetVersion() != entry.GetVersion() {
			return out, ReleaseRejectVersionMismatch, errors.New("parameter version mismatch")
		}
		sum := sha256.Sum256([]byte(parameter.GetValue()))
		if entry.GetParameterDigest() == "" || !strings.EqualFold(hex.EncodeToString(sum[:]), entry.GetParameterDigest()) {
			return out, ReleaseRejectDigestMismatch, errors.New("parameter digest mismatch")
		}
		if parameter.GetContentType() != entry.GetContentType() {
			return out, ReleaseRejectDigestMismatch, errors.New("parameter content type mismatch")
		}
		p := ReleaseParameter{value: parameter.GetValue(), entry: out.entry}
		out.parameter = &p
		return out, "", nil

	case "secret":
		live, err := l.client.getSecretMetadata(ctx, r.display(), entry.GetVersion())
		if err != nil {
			if errors.Is(err, errSecretMetadataRefMismatch) {
				return out, ReleaseRejectVersionMismatch, err
			}
			return out, ReleaseRejectResolutionFailed, err
		}
		if live.Path != r.display() {
			return out, ReleaseRejectVersionMismatch, errors.New("secret metadata resource reference mismatch")
		}
		var exact *SecretVersionInfo
		matches := 0
		for i := range live.Versions {
			if live.Versions[i].Version == entry.GetVersion() {
				exact = &live.Versions[i]
				matches++
			}
		}
		if exact == nil || matches != 1 {
			return out, ReleaseRejectResolutionFailed, errors.New("secret version metadata unavailable")
		}
		if exact.State != "enabled" || exact.DestroyedAtUnixMS != 0 {
			return out, ReleaseRejectResolutionFailed, errors.New("secret version is unavailable")
		}
		if exact.ExpiresAtUnixMS > 0 && exact.ExpiresAtUnixMS <= time.Now().UnixMilli() {
			return out, ReleaseRejectResolutionFailed, errors.New("secret version is unavailable")
		}
		var bindingKey BindingKey
		if exact.Bound {
			bindingKey = l.cfg.BindingKeys[entry.GetAlias()]
			if !bindingKey.IsSet() {
				return out, ReleaseRejectBindingKeyUnavailable, errors.New("secret binding key unavailable")
			}
		}
		secret, err := l.client.GetSecret(ctx, r.display(), WithVersion(entry.GetVersion()), WithBindingKeyValue(bindingKey))
		if err != nil {
			if errors.Is(err, errSecretResponseIdentityMismatch) {
				return out, ReleaseRejectVersionMismatch, err
			}
			return out, ReleaseRejectResolutionFailed, err
		}
		if secret.Version() != entry.GetVersion() {
			return out, ReleaseRejectVersionMismatch, errors.New("secret version mismatch")
		}
		if secret.Path() != r.display() {
			return out, ReleaseRejectVersionMismatch, errors.New("secret resource reference mismatch")
		}
		if secret.ContentType() != entry.GetContentType() {
			return out, ReleaseRejectVersionMismatch, errors.New("secret content type mismatch")
		}
		secret = cloneSecret(secret)
		out.secret = &secret
		return out, "", nil
	default:
		return out, ReleaseRejectResolutionFailed, errors.New("unknown release entry kind")
	}
}

func sameResourceRef(a, b *kmsv1.ResourceRef) bool {
	if a == nil || b == nil || a.GetNamespace() == nil || b.GetNamespace() == nil {
		return false
	}
	return refFromProto(a) == refFromProto(b)
}

func releaseHasAddress(release *kmsv1.ConfigurationRelease, ns namespaceRef, name string, schemaVersion uint64) bool {
	return release != nil && release.GetNamespace() != nil &&
		release.GetNamespace().GetEnv() == ns.env && release.GetNamespace().GetApp() == ns.app &&
		release.GetName() == name && release.GetSchemaVersion() == schemaVersion
}

func (l *ReleaseLoader) getActive(ctx context.Context, ns namespaceRef) (releaseCandidate, error) {
	if !l.sessionRegistered {
		return releaseCandidate{}, errors.New("kmsclient: a registered release session is required")
	}
	cctx, cancel := l.client.callCtx(ctx)
	defer cancel()
	t, err := l.client.releases.GetInstanceRelease(cctx, &kmsv1.GetInstanceReleaseRequest{Session: l.sessionRef(ns)})
	if err != nil {
		return releaseCandidate{}, mapError(err)
	}
	if t.GetRelease() == nil {
		return releaseCandidate{}, ErrNotFound
	}
	if !releaseHasAddress(t.Release, ns, l.cfg.Name, l.trackSchemaVersion) {
		return releaseCandidate{}, errors.New("kmsclient: instance target identity mismatch")
	}
	return releaseCandidate{release: t.Release, revision: t.TargetRevision, activationRevision: t.ActivationRevision, sessionTarget: true, sessionID: l.sessionID}, nil
}

func waitForReleaseWatchStop(ctx context.Context, cancel context.CancelFunc, done <-chan struct{}, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return
	case <-ctx.Done():
	case <-timer.C:
	}
	cancel()
	<-done
}

func (l *ReleaseLoader) watchLoop(ctx context.Context, ns namespaceRef, events chan releaseCandidate, gracefulStop <-chan struct{}) error {
	attempt := 0
	stopping := false
	for ctx.Err() == nil {
		renewed := l.client.renewalSignal()
		receivedEvent, stopped, err := l.watchSession(ctx, ns, events, gracefulStop)
		if stopped {
			return nil
		}
		if ctx.Err() != nil {
			return nil
		}
		if stopping {
			// The one immediate graceful-shutdown reconnect failed. There is
			// no live stream on which the queued acknowledgement can be sent.
			return nil
		}
		select {
		case <-renewed:
			attempt = 0
			l.recordReconnect()
			continue
		default:
		}
		if terminalReleaseWatchError(err) {
			return mapError(err)
		}
		if receivedEvent {
			attempt = 0
		}
		l.recordReconnect()
		delay := backoffDelay(attempt)
		attempt++
		l.client.logf("kmsclient: release watch ended (%v); reconnecting in %s", err, delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-gracefulStop:
			timer.Stop()
			stopping = true
		case <-renewed:
			timer.Stop()
			attempt = 0
		case <-timer.C:
		}
	}
	return nil
}

func terminalReleaseWatchError(err error) bool {
	mapped := mapError(err)
	return errors.Is(mapped, ErrInvalidArgument) || errors.Is(mapped, ErrNotFound) ||
		errors.Is(mapped, ErrPermissionDenied) || errors.Is(mapped, ErrUnauthenticated) ||
		errors.Is(mapped, ErrFailedPrecondition)
}

func (l *ReleaseLoader) watchSession(ctx context.Context, ns namespaceRef, events chan releaseCandidate, gracefulStop <-chan struct{}) (bool, bool, error) {
	stream, err := l.client.releases.WatchRelease(l.client.withAuth(ctx))
	if err != nil {
		return false, false, err
	}
	if err := stream.Send(&kmsv1.WatchReleaseRequest{Request: &kmsv1.WatchReleaseRequest_Register{
		Register: &kmsv1.ReleaseWatchRegistration{
			Namespace:        ns.proto(),
			Name:             l.cfg.Name,
			ClientName:       l.client.clientName,
			InstanceId:       l.instanceID,
			SessionId:        l.wireSessionID(),
			LastSeenRevision: l.lastSeen.Load(),
			SchemaVersion:    new(l.trackSchemaVersion),
		},
	}}); err != nil {
		return false, false, err
	}
	if err := l.sendPendingAcks(stream, true); err != nil {
		return false, false, err
	}
	receivedEvent := false

	recv := make(chan struct {
		event *kmsv1.WatchReleaseEvent
		err   error
	}, 1)
	go func() {
		event, recvErr := stream.Recv()
		recv <- struct {
			event *kmsv1.WatchReleaseEvent
			err   error
		}{event: event, err: recvErr}
	}()
	for {
		select {
		case <-ctx.Done():
			return receivedEvent, false, ctx.Err()
		case <-gracefulStop:
			if err := l.sendPendingAcks(stream, false); err != nil {
				return receivedEvent, false, err
			}
			if err := stream.CloseSend(); err != nil {
				return receivedEvent, false, err
			}
			// Client-stream ordering guarantees that the server reads every
			// acknowledgement sent before EOF. Drain server messages until it
			// observes that EOF and closes its side of the stream.
			for {
				select {
				case <-ctx.Done():
					return receivedEvent, true, ctx.Err()
				case item := <-recv:
					if item.err != nil {
						if errors.Is(item.err, io.EOF) {
							return receivedEvent, true, nil
						}
						return receivedEvent, false, item.err
					}
					if item.event != nil {
						receivedEvent = true
					}
					go func() {
						next, recvErr := stream.Recv()
						recv <- struct {
							event *kmsv1.WatchReleaseEvent
							err   error
						}{event: next, err: recvErr}
					}()
				}
			}
		case <-l.ackSignal:
			if err := l.sendPendingAcks(stream, false); err != nil {
				return receivedEvent, false, err
			}
		case item := <-recv:
			if item.err != nil {
				return receivedEvent, false, item.err
			}
			event := item.event
			if event != nil {
				switch payload := event.GetEvent().(type) {
				case *kmsv1.WatchReleaseEvent_Target:
					t := payload.Target
					if l.sessionRegistered && releaseHasAddress(t.GetRelease(), ns, l.cfg.Name, l.trackSchemaVersion) {
						receivedEvent = true
						l.advanceLastSeen(t.TargetRevision)
						offerLatestCandidate(events, releaseCandidate{release: t.Release, revision: t.TargetRevision, activationRevision: t.ActivationRevision, sessionTarget: true, sessionID: l.sessionID, source: releaseCandidateSourceReconciliation})
					}
				case *kmsv1.WatchReleaseEvent_Heartbeat:
					if payload.Heartbeat != nil {
						receivedEvent = true
						l.advanceLastSeen(event.GetRevision())
					}
				case *kmsv1.WatchReleaseEvent_AcknowledgementRejected:
					if l.handleAcknowledgementRejected(ns, payload.AcknowledgementRejected) {
						receivedEvent = true
					}
					// Rejection events describe retained client state, not a
					// release cursor. In particular, their envelope revision must
					// never suppress a later activation.
				}
			}
			go func() {
				next, recvErr := stream.Recv()
				recv <- struct {
					event *kmsv1.WatchReleaseEvent
					err   error
				}{event: next, err: recvErr}
			}()
		}
	}
}

func offerLatestCandidate(ch chan releaseCandidate, candidate releaseCandidate) {
	select {
	case ch <- candidate:
		return
	default:
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- candidate:
	default:
	}
}

func (l *ReleaseLoader) advanceLastSeen(revision uint64) {
	for {
		current := l.lastSeen.Load()
		if revision <= current || l.lastSeen.CompareAndSwap(current, revision) {
			return
		}
	}
}

// ackDivergence is the bounded divergence summary attached to applied acks.
type ackDivergence struct {
	divergent  bool
	fieldCount uint32
}

const maxAckDivergentFieldCount = 65535

func divergenceFromReporter(reporter ReleaseDivergenceReporter) ackDivergence {
	var result ackDivergence
	func() {
		defer func() { _ = recover() }()
		divergent, count := reporter.ReleaseDivergence()
		if !divergent {
			return
		}
		result.divergent = true
		switch {
		case count < 0:
			result.fieldCount = 0
		case count > maxAckDivergentFieldCount:
			result.fieldCount = maxAckDivergentFieldCount
		default:
			result.fieldCount = uint32(count)
		}
	}()
	return result
}

func (l *ReleaseLoader) ack(ns namespaceRef, candidate releaseCandidate, state, rejectionCategory string) {
	l.ackWithDivergence(ns, candidate, state, rejectionCategory, ackDivergence{})
}

func (l *ReleaseLoader) ackWithDivergence(ns namespaceRef, candidate releaseCandidate, state, rejectionCategory string, divergence ackDivergence) {
	l.ackMu.Lock()
	// A cancelled callback may finish after Run has returned. It must not
	// publish an event under a subsequent execution's session identity.
	if candidate.sessionID != "" && candidate.sessionID != l.sessionID {
		l.ackMu.Unlock()
		return
	}
	ack := &kmsv1.ReleaseAcknowledgement{
		Namespace:          ns.proto(),
		Name:               l.cfg.Name,
		Version:            candidate.release.GetVersion(),
		ActivationRevision: candidate.revision,
		ClientName:         l.client.clientName,
		InstanceId:         l.instanceID,
		State:              state,
		RejectionCategory:  rejectionCategory,
		TimestampUnixMs:    time.Now().UnixMilli(),
		SchemaVersion:      l.trackSchemaVersion,
		// Diagnostic is intentionally empty: arbitrary application errors may
		// contain secret plaintext and therefore are never forwarded implicitly.
	}
	if candidate.sessionTarget {
		ack.SessionId = l.sessionID
		ack.TargetRevision = candidate.revision
		ack.ActivationRevision = candidate.activationRevision
	}
	if state == ReleaseStateApplied && divergence.divergent {
		ack.AppliedDivergent = true
		ack.DivergentFieldCount = divergence.fieldCount
	}
	current := l.pendingAck[state]
	currentRevision := current.GetActivationRevision()
	if current.GetSessionId() != "" {
		currentRevision = current.GetTargetRevision()
	}
	if current == nil || currentRevision <= candidate.revision {
		nextSequence := l.nextAckSequence.Add(1)
		if nextSequence == 0 {
			nextSequence = 1
		}
		ack.Sequence = nextSequence
		l.pendingAck[state] = ack
		l.ackGeneration[state] = nextSequence
		l.dirtyAck[state] = true
	}
	l.ackMu.Unlock()
	select {
	case l.ackSignal <- struct{}{}:
	default:
	}
}

func (l *ReleaseLoader) handleAcknowledgementRejected(ns namespaceRef, rejected *kmsv1.ReleaseAcknowledgementRejectedEvent) bool {
	if rejected == nil || rejected.GetSessionId() != l.wireSessionID() || (rejected.GetReason() != "activation_unavailable" && rejected.GetReason() != "target_unavailable") || rejected.GetNamespace() == nil ||
		rejected.GetNamespace().GetEnv() != ns.env || rejected.GetNamespace().GetApp() != ns.app ||
		rejected.GetName() != l.cfg.Name || rejected.GetSchemaVersion() != l.trackSchemaVersion ||
		rejected.GetClientName() != l.client.clientName || rejected.GetInstanceId() != l.instanceID ||
		rejected.GetSequence() == 0 {
		return false
	}
	l.ackMu.Lock()
	defer l.ackMu.Unlock()
	ack := l.pendingAck[rejected.GetState()]
	if ack == nil || ack.GetSequence() != rejected.GetSequence() ||
		ack.GetVersion() != rejected.GetVersion() || ack.GetTargetRevision() != rejected.GetTargetRevision() || ack.GetActivationRevision() != rejected.GetActivationRevision() ||
		ack.GetState() != rejected.GetState() {
		return true
	}
	delete(l.pendingAck, rejected.GetState())
	delete(l.dirtyAck, rejected.GetState())
	return true
}

func (l *ReleaseLoader) sendPendingAcks(stream kmsv1.ConfigurationReleaseService_WatchReleaseClient, replay bool) error {
	type pendingSend struct {
		ack        *kmsv1.ReleaseAcknowledgement
		generation uint64
	}
	l.ackMu.Lock()
	states := make([]string, 0, len(l.pendingAck))
	for state := range l.pendingAck {
		if !replay && !l.dirtyAck[state] {
			continue
		}
		states = append(states, state)
	}
	// Replay the original causal order, never the alphabetical state order.
	sort.Slice(states, func(i, j int) bool { return l.ackGeneration[states[i]] < l.ackGeneration[states[j]] })
	acks := make([]pendingSend, 0, len(states))
	for _, state := range states {
		acks = append(acks, pendingSend{
			ack:        proto.Clone(l.pendingAck[state]).(*kmsv1.ReleaseAcknowledgement),
			generation: l.ackGeneration[state],
		})
	}
	l.ackMu.Unlock()
	for _, pending := range acks {
		ack := pending.ack
		if err := stream.Send(&kmsv1.WatchReleaseRequest{Request: &kmsv1.WatchReleaseRequest_Acknowledgement{
			Acknowledgement: ack,
		}}); err != nil {
			return err
		}
		l.ackMu.Lock()
		if l.ackGeneration[ack.GetState()] == pending.generation {
			l.dirtyAck[ack.GetState()] = false
		}
		l.ackMu.Unlock()
	}
	return nil
}

func (l *ReleaseLoader) observe(candidate releaseCandidate) {
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	l.status.ObservedVersion = candidate.release.GetVersion()
	l.status.ObservedRevision = candidate.revision
	l.status.ObservedActivationRevision = candidate.fleetRevision()
	l.stats.Candidates++
}

func (l *ReleaseLoader) setState(state, failure string) {
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	l.status.State = state
	if failure != "" {
		l.status.LastFailureCategory = failure
		l.status.LastFailureAt = time.Now()
	}
}

func (l *ReleaseLoader) setCandidateState(candidate releaseCandidate, state string) {
	l.ackMu.Lock()
	defer l.ackMu.Unlock()
	if candidate.sessionID != "" && candidate.sessionID != l.sessionID {
		return
	}
	l.setState(state, "")
}

// Local status and statistics are recorded before the acknowledgement is
// published so that an observer who sees the acknowledgement also sees every
// counter and status field that describes it. Acknowledgements travel to the
// server on the watch goroutine, so acking first would let a remote observer
// race ahead of the local bookkeeping done here.
func (l *ReleaseLoader) reject(ns namespaceRef, candidate releaseCandidate, category string) {
	l.ackMu.Lock()
	if candidate.sessionID != "" && candidate.sessionID != l.sessionID {
		l.ackMu.Unlock()
		return
	}
	l.recordRejected(category)
	l.ackMu.Unlock()
	l.ack(ns, candidate, ReleaseStateRejected, category)
}

func (l *ReleaseLoader) recordRejected(category string) {
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	l.status.State = ReleaseStateRejected
	l.status.LastFailureCategory = category
	l.status.LastFailureAt = time.Now()
	l.stats.Rejected[category]++
}

func (l *ReleaseLoader) recordApplied(candidate releaseCandidate) {
	l.ackMu.Lock()
	defer l.ackMu.Unlock()
	if candidate.sessionID != "" && candidate.sessionID != l.sessionID {
		return
	}
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	l.status.State = ReleaseStateApplied
	l.status.AppliedVersion = candidate.release.GetVersion()
	l.status.AppliedRevision = candidate.revision
	l.status.AppliedActivationRevision = candidate.fleetRevision()
	l.status.LastFailureCategory = ""
	l.stats.Applied++
}

func (l *ReleaseLoader) recordResolution(duration time.Duration) {
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	l.status.LastResolutionDuration = duration
}

func (l *ReleaseLoader) recordReconnect() {
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	l.status.Reconnects++
	l.stats.Reconnects++
}

func (c releaseCandidate) fleetRevision() uint64 {
	if c.sessionTarget {
		return c.activationRevision
	}
	return c.revision
}
func (l *ReleaseLoader) wireSessionID() string {
	return l.sessionID
}
func (l *ReleaseLoader) sessionRef(ns namespaceRef) *kmsv1.ReleaseSessionRef {
	return &kmsv1.ReleaseSessionRef{Namespace: ns.proto(), Name: l.cfg.Name, SchemaVersion: new(l.trackSchemaVersion), ClientName: l.client.clientName, InstanceId: l.instanceID, SessionId: l.sessionID}
}
func (l *ReleaseLoader) registerSession(ctx context.Context, ns namespaceRef) error {
	if l.sessionID == "" {
		id, err := newReleaseInstanceID()
		if err != nil {
			return err
		}
		l.sessionID = id
	}
	cctx, cancel := l.client.callCtx(ctx)
	defer cancel()
	result, err := l.client.releases.RegisterReleaseSession(cctx, &kmsv1.RegisterReleaseSessionRequest{Session: l.sessionRef(ns), Resume: l.sessionRegistered})
	if status.Code(err) == codes.Unimplemented {
		return errors.New("kmsclient: release sessions are required; upgrade the KMS server before using this SDK")
	}
	if err != nil {
		return mapError(err)
	}
	if !result.PinCapable {
		return errors.New("kmsclient: server did not negotiate required instance targets; upgrade the KMS server")
	}
	l.sessionRegistered = true
	return nil
}
