package netproto

import (
	"container/list"
	"fmt"
	"sync"
	"time"
)

// SessionEntry is one resumable session kept by the cache. The
// secret material is opaque bytes owned by the caller.
type SessionEntry struct {
	ID        string
	Suite     uint16
	Secret    []byte
	IssuedAt  time.Time
	ExpiresAt time.Time
	Uses      int
}

// Expired reports whether the entry is past its expiry at now.
func (e SessionEntry) Expired(now time.Time) bool {
	return !e.ExpiresAt.IsZero() && !now.Before(e.ExpiresAt)
}

// SessionCache is a bounded least recently used store for session
// resumption state. It is safe for concurrent use.
type SessionCache struct {
	mu       sync.Mutex
	capacity int
	order    *list.List
	index    map[string]*list.Element
	evicted  int
}

// NewSessionCache returns a cache holding at most capacity entries.
// A capacity below one is raised to one.
func NewSessionCache(capacity int) *SessionCache {
	if capacity < 1 {
		capacity = 1
	}
	return &SessionCache{
		capacity: capacity,
		order:    list.New(),
		index:    make(map[string]*list.Element),
	}
}

// Put inserts or refreshes one entry, evicting the least recently
// used entry when the cache is full.
func (c *SessionCache) Put(entry SessionEntry) error {
	if entry.ID == "" {
		return fmt.Errorf("session entry needs a non-empty identifier")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	stored := entry
	stored.Secret = append([]byte(nil), entry.Secret...)
	if element, ok := c.index[entry.ID]; ok {
		element.Value = stored
		c.order.MoveToFront(element)
		return nil
	}
	element := c.order.PushFront(stored)
	c.index[entry.ID] = element
	for c.order.Len() > c.capacity {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		victim := oldest.Value.(SessionEntry)
		delete(c.index, victim.ID)
		c.order.Remove(oldest)
		c.evicted++
	}
	return nil
}

// Get returns a copy of the entry for id when present and unexpired
// at now, and marks it most recently used.
func (c *SessionCache) Get(id string, now time.Time) (SessionEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.index[id]
	if !ok {
		return SessionEntry{}, false
	}
	entry := element.Value.(SessionEntry)
	if entry.Expired(now) {
		delete(c.index, id)
		c.order.Remove(element)
		return SessionEntry{}, false
	}
	entry.Uses++
	entry.Secret = append([]byte(nil), entry.Secret...)
	element.Value = entry
	c.order.MoveToFront(element)
	return entry, true
}

// Delete removes one entry and reports whether it existed.
func (c *SessionCache) Delete(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.index[id]
	if !ok {
		return false
	}
	delete(c.index, id)
	c.order.Remove(element)
	return true
}

// Prune drops every entry expired at now and returns the count.
func (c *SessionCache) Prune(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for element := c.order.Back(); element != nil; {
		previous := element.Prev()
		entry := element.Value.(SessionEntry)
		if entry.Expired(now) {
			delete(c.index, entry.ID)
			c.order.Remove(element)
			removed++
		}
		element = previous
	}
	return removed
}

// Len reports how many entries the cache currently holds.
func (c *SessionCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// Evicted reports how many entries capacity pressure removed.
func (c *SessionCache) Evicted() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evicted
}

// IDs lists entry identifiers from most to least recently used.
func (c *SessionCache) IDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, c.order.Len())
	for element := c.order.Front(); element != nil; element = element.Next() {
		ids = append(ids, element.Value.(SessionEntry).ID)
	}
	return ids
}
