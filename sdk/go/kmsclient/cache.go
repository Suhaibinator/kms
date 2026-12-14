package kmsclient

import (
	"strconv"
	"sync"
	"time"
)

// defaultMaxCacheEntries bounds the number of cached parameter entries.
const defaultMaxCacheEntries = 4096

// cache is an optional in-memory read cache for parameters. Secret plaintext
// is deliberately never retained because every read must be authorized and a
// version's availability can change independently of its value.
//
// A nil *cache is a no-op cache: all reads miss and writes are dropped. This
// keeps the hot path branch-free when CacheTTL is 0.
type cache struct {
	ttl        time.Duration
	maxEntries int

	mu         sync.Mutex
	params     map[string]map[string]paramEntry
	paramCount int
	// pending holds one group per path with active reads. Invalidation
	// detaches the group so its late responses cannot refill the cache.
	pending map[string]*pendingReads
}

type pendingReads struct {
	active int
}

type paramEntry struct {
	value   string
	expires time.Time
}

func newCache(ttl time.Duration) *cache {
	if ttl <= 0 {
		return nil
	}
	return &cache{
		ttl:        ttl,
		maxEntries: defaultMaxCacheEntries,
		params:     make(map[string]map[string]paramEntry),
		pending:    make(map[string]*pendingReads),
	}
}

func subKey(version uint64, label string) string {
	return strconv.FormatUint(version, 10) + "\x00" + label
}

func (c *cache) getParam(path string, version uint64, label string) (string, bool) {
	if c == nil {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	byKey, ok := c.params[path]
	if !ok {
		return "", false
	}
	e, ok := byKey[subKey(version, label)]
	if !ok || time.Now().After(e.expires) {
		return "", false
	}
	return e.value, true
}

// loadParam runs fetch outside the cache lock. A read that overlaps a write
// or watch invalidation can still answer its caller, but cannot cache its
// potentially stale result. Only paths with in-flight reads need tracking.
func (c *cache) loadParam(path string, version uint64, label string, fetch func() (string, error)) (string, error) {
	if c == nil {
		return fetch()
	}
	c.mu.Lock()
	group := c.pending[path]
	if group == nil {
		group = &pendingReads{}
		c.pending[path] = group
	}
	group.active++
	c.mu.Unlock()

	value, err := fetch()

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending[path] == group {
		group.active--
		if group.active == 0 {
			delete(c.pending, path)
		}
		if err == nil {
			c.putParamLocked(path, version, label, value)
		}
	}
	return value, err
}

func (c *cache) putParamLocked(path string, version uint64, label, value string) {
	byKey := c.params[path]
	if byKey == nil {
		byKey = make(map[string]paramEntry)
		c.params[path] = byKey
	}
	sk := subKey(version, label)
	if _, exists := byKey[sk]; !exists {
		c.paramCount++
	}
	byKey[sk] = paramEntry{value: value, expires: time.Now().Add(c.ttl)}
	if c.paramCount > c.maxEntries {
		c.evictParamsLocked()
	}
}

// evictParamsLocked brings paramCount back within maxEntries: it first sweeps
// expired entries, then evicts arbitrary entries (Go map iteration order is
// unspecified) until under the cap.
func (c *cache) evictParamsLocked() {
	now := time.Now()
	for path, byKey := range c.params {
		for sk, e := range byKey {
			if now.After(e.expires) {
				delete(byKey, sk)
				c.paramCount--
			}
		}
		if len(byKey) == 0 {
			delete(c.params, path)
		}
	}
	for c.paramCount > c.maxEntries {
		if !c.evictOneParamLocked() {
			return
		}
	}
}

func (c *cache) evictOneParamLocked() bool {
	for path, byKey := range c.params {
		for sk := range byKey {
			delete(byKey, sk)
			c.paramCount--
			if len(byKey) == 0 {
				delete(c.params, path)
			}
			return true
		}
		delete(c.params, path)
	}
	return false
}

// invalidateParam drops every cached view of a parameter path.
func (c *cache) invalidateParam(path string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.invalidateParamLocked(path)
}

// invalidateMatching also covers point reads the watch stream has never
// observed, including RPCs that have not yet populated the cache.
func (c *cache) invalidateMatching(matches func(string) bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for path := range c.params {
		if matches(path) {
			c.invalidateParamLocked(path)
		}
	}
	for path := range c.pending {
		if matches(path) {
			delete(c.pending, path)
		}
	}
}

func (c *cache) invalidateParamLocked(path string) {
	delete(c.pending, path)
	if byKey, ok := c.params[path]; ok {
		c.paramCount -= len(byKey)
		delete(c.params, path)
	}
}
