package fencing

import (
	"errors"
	"fmt"
	"sync"
)

// ErrStaleFenceToken is returned when a presented fence token is non-positive
// or lower than the highest token already accepted by the guard.
var ErrStaleFenceToken = errors.New("stale fence token")

// Guard enforces monotonically increasing fence tokens in a thread-safe manner.
type Guard struct {
	mu          sync.Mutex
	highestSeen int64
}

// NewGuard returns a Guard initialized with the given starting token.
// Negative initial values are clamped to 0.
func NewGuard(initial int64) *Guard {
	if initial < 0 {
		initial = 0
	}
	return &Guard{
		highestSeen: initial,
	}
}

// ValidateAndAdvance verifies that token is positive and at least as large as
// the highest seen token. If token is strictly greater than highestSeen, the
// guard advances highestSeen to token. Non-positive or regressive tokens are
// rejected with ErrStaleFenceToken.
func (g *Guard) ValidateAndAdvance(token int64) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if token <= 0 || token < g.highestSeen {
		return fmt.Errorf("%w: got %d, highest seen %d", ErrStaleFenceToken, token, g.highestSeen)
	}
	if token > g.highestSeen {
		g.highestSeen = token
	}
	return nil
}

// HighestSeen returns the highest fence token accepted so far.
func (g *Guard) HighestSeen() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()

	return g.highestSeen
}
