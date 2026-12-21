package externalmtls

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
)

func nativeWatcher(t *testing.T) *Watcher {
	t.Helper()
	fs, err := fsnotify.NewWatcher()
	if err != nil {
		t.Fatal(err)
	}
	// No periodic check during these tests. The directory events alone
	// must detect each repair or replacement.
	w := newWatcher(zap.NewNop(), fs, 30*time.Millisecond, time.Hour)
	t.Cleanup(w.Close)
	return w
}

func awaitCheck(t *testing.T, w *Watcher) {
	t.Helper()
	select {
	case <-w.Changes():
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for trust check")
	}
}

func TestWatcherBundleRecoveryAndReconfiguration(t *testing.T) {
	dir := t.TempDir()
	roots := filepath.Join(dir, "roots")
	if err := os.Mkdir(roots, 0700); err != nil {
		t.Fatal(err)
	}
	w := nativeWatcher(t)
	path := write(t, dir, "trust.yaml", "anchors: [")
	w.Update(path, Load(path, nil))
	awaitCheck(t, w)

	// Repair the document but leave the referenced bundle missing.
	write(t, dir, "trust.yaml", strings.Replace(trustFile, "prod.pem", "roots/prod.pem", 1))
	awaitCheck(t, w)
	s := Load(path, nil)
	if s.Err() == nil {
		t.Fatal("accepted missing bundle")
	}
	w.Update(path, s)
	awaitCheck(t, w)
	if !slices.Contains(w.fs.WatchList(), roots) {
		t.Fatal("missing bundle did not get a directory watch")
	}
	write(t, roots, "prod.pem", "partial PEM")
	awaitCheck(t, w)
	s = Load(path, nil)
	if s.Err() == nil {
		t.Fatal("accepted partial bundle")
	}
	w.Update(path, s)
	write(t, roots, "prod.pem", certPEM(newCA(t, "prod", "Ed25519", nil).cert))
	awaitCheck(t, w)
	s = Load(path, nil)
	if s.Err() != nil {
		t.Fatal(s.Err())
	}

	// Even a post-load error (e.g. the combined TLS size check) should be
	// recoverable by just replacing the CA bundle.
	failed := s.Disabled("too many CAs")
	if failed.Err() == nil || failed.Status().Revision != s.Status().Revision ||
		len(failed.roots) != 0 || len(failed.byRoot) != 0 || len(failed.Status().Anchors) != 0 {
		t.Fatal("disabled candidate should retain revision but no grants")
	}
	w.Update(path, failed)
	next := write(t, roots, "new.pem", certPEM(newCA(t, "next", "Ed25519", nil).cert))
	if err := os.Rename(next, filepath.Join(roots, "prod.pem")); err != nil {
		t.Fatal(err)
	}
	awaitCheck(t, w)
	if candidate := Load(path, nil); candidate.Err() != nil || candidate.Status().Revision == s.Status().Revision {
		t.Fatal("missed replacement bundle")
	}
	write(t, dir, "trust.yaml", "anchors: []")
	awaitCheck(t, w)
	w.Update(path, Load(path, nil))
	if slices.Contains(w.fs.WatchList(), roots) {
		t.Fatal("dropped bundle directory still watched")
	}
	w.Update("", nil)
	if len(w.fs.WatchList()) != 0 {
		t.Fatal("disabling trust did not release watches")
	}
}

func TestWatcherProjectedVolume(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Kubernetes projected volume uses Unix symlinks")
	}
	dir := t.TempDir()
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	project := func(version string) {
		t.Helper()
		release := filepath.Join(dir, version)
		if err := os.Mkdir(release, 0700); err != nil {
			t.Fatal(err)
		}
		write(t, release, "prod.pem", certPEM(newCA(t, version, "Ed25519", nil).cert))
		link(version, "..data_tmp")
		if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	project("..initial")
	link("..data/prod.pem", "prod.pem")
	// Only the trust-manager volume changes. The config and visible PEM
	// symlink stay untouched across both swaps.
	path := write(t, t.TempDir(), "trust.yaml", strings.Replace(trustFile, "prod.pem", filepath.Join(dir, "prod.pem"), 1))
	s := Load(path, nil)
	if s.Err() != nil {
		t.Fatal(s.Err())
	}
	w := nativeWatcher(t)
	w.Update(path, s)
	awaitCheck(t, w)
	for _, generation := range []string{"..overlap", "..retired"} {
		project(generation)
		awaitCheck(t, w)
		next := Load(path, nil)
		if next.Err() != nil || next.Status().Revision == s.Status().Revision {
			t.Fatalf("missed projected volume change %s", generation)
		}
		w.Update(path, next)
		s = next
	}
}

func TestWatcherDebounceAndPolling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newWatcher(zap.NewNop(), nil, 250*time.Millisecond, time.Minute)
		defer w.Close()
		check := func(want bool) {
			t.Helper()
			synctest.Wait()
			select {
			case <-w.Changes():
				if !want {
					t.Fatal("unexpected trust check")
				}
			default:
				if want {
					t.Fatal("missing trust check")
				}
			}
		}
		w.Update("trust.yaml", nil)
		time.Sleep(200 * time.Millisecond)
		w.Update("replacement.yaml", nil)
		time.Sleep(200 * time.Millisecond)
		check(false)
		time.Sleep(50 * time.Millisecond)
		check(true)
		w.Update("replacement.yaml", nil)
		time.Sleep(time.Second)
		check(false)
		time.Sleep(time.Minute)
		check(true)
		// A full wake queue cannot stall later updates or shutdown.
		time.Sleep(2 * time.Minute)
		w.Update("", nil)
		w.Close()
	})
	var off *Watcher
	off.Update("", nil)
	if off.Changes() != nil {
		t.Fatal("disabled watcher should be inert")
	}
	off.Close()
}
