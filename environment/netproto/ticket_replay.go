package netproto

import (
	"errors"
	"sync"
	"time"
)

// Ticket redemption errors.
var (
	ErrTicketReplay     = errors.New("0-RTT ticket already redeemed")
	ErrTicketExpired    = errors.New("0-RTT ticket age exceeds allowed window")
	ErrTicketFromFuture = errors.New("0-RTT ticket issued in the future beyond clock skew")
)

// TicketStore tracks redeemed 0-RTT PSK tickets so each ticket can
// be used at most once inside its age window.
type TicketStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// NewTicketStore returns an empty ticket store.
func NewTicketStore() *TicketStore {
	return &TicketStore{seen: make(map[string]time.Time)}
}

// Redeem attempts to redeem ticketID issued at issuedAt, evaluated
// at time now. maxAge bounds the ticket age and skew bounds the
// tolerated clock difference in both directions.
//
// Advisory 3 (0-RTT ticket replay): this baseline records nothing
// and checks no age bounds, so the same ticket can be replayed on
// many concurrent connections and long after issuance.
func (s *TicketStore) Redeem(ticketID string, issuedAt, now time.Time, maxAge, skew time.Duration) error {
	_ = ticketID
	_ = issuedAt
	_ = now
	_ = maxAge
	_ = skew
	return nil
}

// SeenCount reports how many tickets are currently tracked.
func (s *TicketStore) SeenCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}
