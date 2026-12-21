package externalmtls

import (
	"maps"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
)

// Watcher coalesces filesystem notifications into requests to re-read trust.
// Only the serve loop loads, compares and publishes snapshots. It also owns
// Update and Close, calling them serially. A nil watcher disables watching.
type Watcher struct {
	fs      *fsnotify.Watcher
	log     *zap.Logger
	updates chan map[string]bool
	changes chan struct{}
	stop    chan struct{}
	done    chan struct{}
}

// NewWatcher starts a directory watcher with periodic reconciliation for
// missed events and filesystems without native notifications.
func NewWatcher(log *zap.Logger) *Watcher {
	fs, err := fsnotify.NewWatcher()
	if err != nil {
		log.Warn("external mTLS directory notifications unavailable, using periodic checks", zap.Error(err))
	}
	return newWatcher(log, fs, 250*time.Millisecond, time.Minute)
}

func newWatcher(log *zap.Logger, fs *fsnotify.Watcher, quiet, period time.Duration) *Watcher {
	w := &Watcher{
		fs: fs, log: log, updates: make(chan map[string]bool),
		changes: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
	go w.run(quiet, period)
	return w
}

// Changes signals that the trust file and all bundles should be re-read.
// A signal does not imply a content change. The caller compares revisions.
func (w *Watcher) Changes() <-chan struct{} {
	if w == nil {
		return nil
	}
	return w.changes
}

// Update follows the latest candidate, even when rejected. Watch directories
// so an atomic rename or projected volume swap doesn't detach a file watch.
// Reconcile even on an unchanged revision to restore lost directory watches.
func (w *Watcher) Update(path string, candidate *Snapshot) {
	if w == nil {
		return
	}
	files, dirs := make(map[string]bool), make(map[string]bool)
	add := func(path string) {
		path = filepath.Clean(path)
		dir := filepath.Dir(path)
		files[path], files[dir], dirs[dir] = true, true, true
	}
	if path != "" {
		add(path)
		if candidate != nil {
			for _, bundle := range candidate.bundles {
				add(bundle)
			}
		}
	}
	if w.fs != nil {
		for _, dir := range w.fs.WatchList() {
			if dirs[dir] {
				delete(dirs, dir)
			} else {
				_ = w.fs.Remove(dir)
			}
		}
		for dir := range dirs {
			if err := w.fs.Add(dir); err != nil {
				w.log.Warn("external mTLS directory watch unavailable, using periodic checks", zap.Error(err))
			}
		}
	}
	select {
	case w.updates <- files:
	case <-w.stop:
	}
}

// Drain the native channels separately from Add and Remove. On Windows the
// backend processes watch updates and sends events on the same goroutine.
func (w *Watcher) run(quiet, period time.Duration) {
	defer close(w.done)
	var events <-chan fsnotify.Event
	var failures <-chan error
	if w.fs != nil {
		events, failures = w.fs.Events, w.fs.Errors
	}
	var files map[string]bool
	wake := func() {
		if len(files) == 0 {
			return
		}
		select {
		case w.changes <- struct{}{}:
		default:
		}
	}
	poll := time.NewTicker(period)
	defer poll.Stop()
	timer := time.NewTimer(quiet)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-w.stop:
			return
		case next := <-w.updates:
			if maps.Equal(next, files) {
				continue
			}
			// Close the gap between the first read and watch registration.
			files = next
		case event, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			// Kubernetes swaps ..data and creates timestamped .. directories
			// while the file names visible to workloads stay unchanged.
			if !files[event.Name] && !strings.HasPrefix(filepath.Base(event.Name), "..") {
				continue
			}
		case err, ok := <-failures:
			if !ok {
				failures = nil
				continue
			}
			w.log.Warn("external mTLS watch lost events, rechecking trust", zap.Error(err))
		case <-poll.C:
			// Keep a hard upper bound even if a busy directory keeps
			// postponing the quiet timer.
			wake()
			continue
		case <-timer.C:
			wake()
			continue
		}
		timer.Reset(quiet)
	}
}

// Close releases watches without requiring a reader on Changes.
func (w *Watcher) Close() {
	if w == nil {
		return
	}
	select {
	case <-w.stop:
		return
	default:
	}
	if w.fs != nil {
		_ = w.fs.Close()
	}
	close(w.stop)
	<-w.done
}
