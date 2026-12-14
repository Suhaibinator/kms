package kmsclient

import (
	"strconv"
	"testing"
	"time"
)

// TestCacheBoundedSize proves the L2 fix: reading many distinct
// (path,version,label) tuples cannot grow the cache without bound; eviction
// keeps parameters at or below maxEntries, and the entry counter stays accurate.
func TestCacheBoundedSize(t *testing.T) {
	c := newCache(time.Minute)
	c.maxEntries = 8

	const inserts = 1000
	for i := range inserts {
		c.putParamLocked("/p/"+strconv.Itoa(i), uint64(i), "", "v")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.paramCount > c.maxEntries {
		t.Errorf("paramCount = %d, want <= %d", c.paramCount, c.maxEntries)
	}
	if got := countEntries(c.params); got != c.paramCount {
		t.Errorf("paramCount %d != actual param entries %d (counter drift)", c.paramCount, got)
	}
}

// TestCacheEvictionSweepsExpired proves eviction reclaims expired entries: after
// a batch expires, refilling past the cap sweeps them rather than dropping live
// entries needlessly, and the cache stays bounded.
func TestCacheEvictionSweepsExpired(t *testing.T) {
	c := newCache(20 * time.Millisecond)
	c.maxEntries = 50

	for i := range 50 {
		c.putParamLocked("/old/"+strconv.Itoa(i), uint64(i), "", "v")
	}
	time.Sleep(40 * time.Millisecond) // let the first batch expire

	for i := range 50 {
		c.putParamLocked("/new/"+strconv.Itoa(i), uint64(i), "", "v")
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.paramCount > c.maxEntries {
		t.Errorf("paramCount = %d after expiry+refill, want <= %d", c.paramCount, c.maxEntries)
	}
	if got := countEntries(c.params); got != c.paramCount {
		t.Errorf("counter drift: paramCount=%d actual=%d", c.paramCount, got)
	}
}

// TestCacheInvalidateDecrementsCount ensures per-path invalidation keeps the
// entry counter accurate, so watch-driven invalidation cannot let the counter
// drift and defeat the cap.
func TestCacheInvalidateDecrementsCount(t *testing.T) {
	c := newCache(time.Minute)

	c.putParamLocked("/p", 1, "", "v1")
	c.putParamLocked("/p", 2, "", "v2")
	if c.paramCount != 2 {
		t.Fatalf("count = %d, want 2", c.paramCount)
	}

	c.invalidateParam("/p")
	if c.paramCount != 0 {
		t.Errorf("after invalidate, count = %d, want 0", c.paramCount)
	}
	if len(c.params) != 0 {
		t.Errorf("map not emptied after invalidate: params=%d", len(c.params))
	}
}

func countEntries(m map[string]map[string]paramEntry) int {
	n := 0
	for _, byKey := range m {
		n += len(byKey)
	}
	return n
}

func TestCacheTracksOnlyInFlightReadsForInvalidatedPath(t *testing.T) {
	c := newCache(time.Hour)
	// Nested fetches model overlapping RPCs without relying on scheduling.
	_, err := c.loadParam("/a", 0, "", func() (string, error) {
		return c.loadParam("/a", 0, "previous", func() (string, error) {
			return c.loadParam("/b", 0, "", func() (string, error) {
				c.invalidateParam("/a")
				return "value", nil
			})
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.loadParam("/failed", 0, "", func() (string, error) {
		return "", ErrNotFound
	}); err != ErrNotFound {
		t.Fatalf("fetch error = %v, want ErrNotFound", err)
	}
	if v, ok := c.getParam("/b", 0, ""); !ok || v != "value" {
		t.Fatal("unrelated cache fill was discarded")
	}
	if c.paramCount != 1 || len(c.pending) != 0 {
		t.Fatalf("cached %d entries, %d pending, want only /b cached and none pending", c.paramCount, len(c.pending))
	}
}
