package lease

import (
	"context"
	"log/slog"
	"time"

	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/store"
)

const DefaultSweepInterval = 5 * time.Second

// Sweeper periodically checks node leases and transitions expired nodes offline.
type Sweeper struct {
	store    store.Store
	interval time.Duration
	logger   *slog.Logger
}

// NewSweeper constructs a Lease Sweeper with the given interval (defaulting to 5s).
func NewSweeper(s store.Store, interval time.Duration) *Sweeper {
	if interval <= 0 {
		interval = DefaultSweepInterval
	}
	return &Sweeper{
		store:    s,
		interval: interval,
		logger:   slog.Default(),
	}
}

// Start runs the periodic sweep loop until ctx is cancelled.
func (s *Sweeper) Start(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			offline, err := s.store.SweepExpiredLeases(ctx, now.UTC())
			if err != nil {
				s.logger.Error("lease sweep failed", "error", err)
				continue
			}
			if len(offline) > 0 {
				s.logger.Warn("marked expired nodes offline", "nodes", offline)
			}
		}
	}
}
