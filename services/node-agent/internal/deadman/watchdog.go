package deadman

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// MinTimeout is the minimum allowed dead-man's timer duration for production use.
	MinTimeout = 2 * time.Second
	// DefaultTimeout is the default dead-man's timer duration.
	DefaultTimeout = 3 * time.Second
	// MaxTimeout is the maximum allowed dead-man's timer duration for production use.
	MaxTimeout = 5 * time.Second
)

var modifierAliases = map[string]string{
	"Control":   "Control",
	"Control_L": "Control",
	"Control_R": "Control",
	"Alt":       "Alt",
	"Alt_L":     "Alt",
	"Alt_R":     "Alt",
	"Shift":     "Shift",
	"Shift_L":   "Shift",
	"Shift_R":   "Shift",
	"Meta":      "Meta",
	"Meta_L":    "Meta",
	"Meta_R":    "Meta",
	"Super_L":   "Meta",
	"Super_R":   "Meta",
}

// NormalizeModifier maps X11 keysym modifier aliases (e.g. Control_L, Super_L)
// to canonical Watchdog modifier names.
func NormalizeModifier(mod string) (string, bool) {
	canon, ok := modifierAliases[strings.TrimSpace(mod)]
	return canon, ok
}

var allowedButtons = map[string]struct{}{
	"left":   {},
	"middle": {},
	"right":  {},
}

// ReleaseFunc releases any currently held modifier keys and mouse buttons.
type ReleaseFunc func(ctx context.Context, modifiers []string, buttons []string) error

// Watchdog tracks currently held modifier keys and mouse buttons and fires a
// dead-man's release callback if no Touch() heartbeat arrives before timeout.
type Watchdog struct {
	mu        sync.Mutex
	releaseFn ReleaseFunc
	timeout   time.Duration

	modifiers map[string]struct{}
	buttons   map[string]struct{}
	timer     *time.Timer
	timerGen  uint64
}

// NewWatchdog creates a Watchdog whose timeout is clamped to [2s, 5s].
func NewWatchdog(releaseFn ReleaseFunc, timeout time.Duration) *Watchdog {
	if timeout <= 0 {
		timeout = DefaultTimeout
	} else if timeout < MinTimeout {
		timeout = MinTimeout
	} else if timeout > MaxTimeout {
		timeout = MaxTimeout
	}
	return newWatchdog(releaseFn, timeout)
}

// NewWatchdogWithTimeout creates a Watchdog with an unclamped positive timeout
// for deterministic fast unit testing.
func NewWatchdogWithTimeout(releaseFn ReleaseFunc, timeout time.Duration) *Watchdog {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return newWatchdog(releaseFn, timeout)
}

func newWatchdog(releaseFn ReleaseFunc, timeout time.Duration) *Watchdog {
	return &Watchdog{
		releaseFn: releaseFn,
		timeout:   timeout,
		modifiers: make(map[string]struct{}),
		buttons:   make(map[string]struct{}),
	}
}

// PressModifier records a supported modifier key (or X11 keysym alias) as held
// and arms/resets the timer.
func (w *Watchdog) PressModifier(mod string) {
	canon, ok := NormalizeModifier(mod)
	if !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	w.modifiers[canon] = struct{}{}
	w.resetTimerLocked()
}

// ReleaseModifier clears a modifier key (or X11 keysym alias) from the held
// ledger and stops the timer if no inputs remain held.
func (w *Watchdog) ReleaseModifier(mod string) {
	canon, ok := NormalizeModifier(mod)
	if !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	delete(w.modifiers, canon)
	if w.hasHeldLocked() {
		w.resetTimerLocked()
	} else {
		w.stopTimerLocked()
	}
}

// PressButton records a supported mouse button as held and arms/resets the timer.
func (w *Watchdog) PressButton(btn string) {
	if _, ok := allowedButtons[btn]; !ok {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	w.buttons[btn] = struct{}{}
	w.resetTimerLocked()
}

// ReleaseButton clears a mouse button from the held ledger and stops the
// timer if no inputs remain held.
func (w *Watchdog) ReleaseButton(btn string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	delete(w.buttons, btn)
	if w.hasHeldLocked() {
		w.resetTimerLocked()
	} else {
		w.stopTimerLocked()
	}
}

// HeldState returns sorted snapshots of the currently held modifiers and buttons.
func (w *Watchdog) HeldState() (modifiers []string, buttons []string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	return snapshotSorted(w.modifiers), snapshotSorted(w.buttons)
}

// Touch resets the dead-man's timer if any modifier key or mouse button is held.
func (w *Watchdog) Touch() {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.hasHeldLocked() {
		w.resetTimerLocked()
	}
}

// ReleaseAll idempotently stops the timer, clears the held-input ledger, and
// invokes ReleaseFunc for all inputs that were held at the time of the call.
func (w *Watchdog) ReleaseAll(ctx context.Context, reason string) error {
	_ = reason
	mods, btns := w.drainHeld()
	if len(mods) == 0 && len(btns) == 0 {
		return nil
	}
	if w.releaseFn == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return w.releaseFn(ctx, mods, btns)
}

func (w *Watchdog) drainHeld() ([]string, []string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.stopTimerLocked()
	if !w.hasHeldLocked() {
		return nil, nil
	}

	mods := snapshotSorted(w.modifiers)
	btns := snapshotSorted(w.buttons)
	clear(w.modifiers)
	clear(w.buttons)
	return mods, btns
}

func (w *Watchdog) hasHeldLocked() bool {
	return len(w.modifiers) > 0 || len(w.buttons) > 0
}

func (w *Watchdog) stopTimerLocked() {
	w.timerGen++
	if w.timer != nil {
		w.timer.Stop()
		w.timer = nil
	}
}

func (w *Watchdog) resetTimerLocked() {
	w.timerGen++
	gen := w.timerGen
	if w.timer != nil {
		w.timer.Stop()
	}
	timeout := w.timeout
	w.timer = time.AfterFunc(timeout, func() {
		w.onTimeout(gen)
	})
}

func (w *Watchdog) onTimeout(gen uint64) {
	w.mu.Lock()
	if w.timerGen != gen || !w.hasHeldLocked() {
		w.mu.Unlock()
		return
	}
	w.timer = nil
	w.timerGen++
	mods := snapshotSorted(w.modifiers)
	btns := snapshotSorted(w.buttons)
	clear(w.modifiers)
	clear(w.buttons)
	releaseFn := w.releaseFn
	timeout := w.timeout
	w.mu.Unlock()

	if releaseFn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_ = releaseFn(ctx, mods, btns)
}

func snapshotSorted(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
