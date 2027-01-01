package canary

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Ring identifies the staged canary promotion tier.
type Ring int

const (
	Ring0 Ring = 0 // Small canary cohort (e.g. 5 nodes)
	Ring1 Ring = 1 // Early majority cohort
	Ring2 Ring = 2 // Full fleet cohort
)

// RolloutState represents the lifecycle state of a staged binary rollout.
type RolloutState string

const (
	StatePending    RolloutState = "pending"
	StateBaking     RolloutState = "baking"
	StateCompleted  RolloutState = "completed"
	StateRolledBack RolloutState = "rolled_back"
)

var (
	ErrInvalidSignature = errors.New("release manifest signature verification failed")
	ErrInvalidManifest  = errors.New("release manifest is incomplete")
	ErrRolloutClosed    = errors.New("rollout is already in a terminal state")
)

// ReleaseManifest describes a signed Node Agent or Selkies binary release.
type ReleaseManifest struct {
	Component   string `json:"component"` // e.g. "cgc-node-agent" or "selkies"
	Version     string `json:"version"`
	ArtifactURL string `json:"artifact_url"`
	SHA256Hex   string `json:"sha256"`
	Signature   []byte `json:"signature"` // Ed25519 signature over CanonicalPayload()
}

// CanonicalPayload returns the deterministic byte representation signed by the release key.
func (m ReleaseManifest) CanonicalPayload() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%s", m.Component, m.Version, m.ArtifactURL, m.SHA256Hex))
}

// Verify checks manifest completeness and Ed25519 signature authenticity.
func (m ReleaseManifest) Verify(pubKey ed25519.PublicKey) error {
	if m.Component == "" || m.Version == "" || m.ArtifactURL == "" || len(m.SHA256Hex) != 64 {
		return ErrInvalidManifest
	}
	if _, err := hex.DecodeString(m.SHA256Hex); err != nil {
		return fmt.Errorf("%w: invalid sha256 hex", ErrInvalidManifest)
	}
	if len(pubKey) != ed25519.PublicKeySize || len(m.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	if !ed25519.Verify(pubKey, m.CanonicalPayload(), m.Signature) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyArtifactDigest confirms downloaded binary bytes match the signed SHA-256 digest.
func (m ReleaseManifest) VerifyArtifactDigest(data []byte) bool {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]) == m.SHA256Hex
}

// NodeLeaseHealth reports whether a node maintained a healthy lease during the bake window.
type NodeLeaseHealth struct {
	NodeID        string
	Healthy       bool
	ActiveSlot    string // "slot-a" or "slot-b"
	FailureReason string
}

// RolloutDecision captures the outcome of evaluating a ring's bake window.
type RolloutDecision struct {
	State              RolloutState
	CurrentRing        Ring
	PromotedNodes      []string
	RollbackNodes      []string
	FailedNodes        []string
	PreserveChromeData bool
	Reason             string
}

// Controller coordinates Ring 0 -> Ring 1 -> Ring 2 binary promotion and automatic rollback.
type Controller struct {
	mu           sync.Mutex
	id           string
	manifest     ReleaseManifest
	rings        map[Ring][]string
	currentRing  Ring
	state        RolloutState
	bakeWindow   time.Duration
	ringStarted  time.Time
	rolledBackAt time.Time
	now          func() time.Time
}

// NewController validates the signed manifest and initializes a Ring 0 -> 1 -> 2 rollout.
func NewController(
	id string,
	manifest ReleaseManifest,
	pubKey ed25519.PublicKey,
	rings map[Ring][]string,
	bakeWindow time.Duration,
) (*Controller, error) {
	if err := manifest.Verify(pubKey); err != nil {
		return nil, err
	}
	if len(rings[Ring0]) == 0 {
		return nil, errors.New("ring 0 canary cohort must contain at least one node")
	}
	if bakeWindow <= 0 {
		bakeWindow = 2 * time.Minute
	}
	copied := make(map[Ring][]string, 3)
	for _, r := range []Ring{Ring0, Ring1, Ring2} {
		nodes := rings[r]
		cp := make([]string, len(nodes))
		copy(cp, nodes)
		copied[r] = cp
	}
	return &Controller{
		id:          id,
		manifest:    manifest,
		rings:       copied,
		currentRing: Ring0,
		state:       StatePending,
		bakeWindow:  bakeWindow,
		now:         time.Now,
	}, nil
}

// StartRing0 begins the rollout on Ring 0 and returns the target node IDs.
func (c *Controller) StartRing0() ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != StatePending {
		return nil, ErrRolloutClosed
	}
	c.state = StateBaking
	c.currentRing = Ring0
	c.ringStarted = c.now()
	out := make([]string, len(c.rings[Ring0]))
	copy(out, c.rings[Ring0])
	return out, nil
}

// EvaluateBakeWindow inspects lease health for the active ring.
// Any unhealthy lease immediately halts promotion to subsequent rings and triggers
// atomic A/B rollback on all promoted rings without touching Chrome profile directories.
func (c *Controller) EvaluateBakeWindow(healthByNode map[string]NodeLeaseHealth) (RolloutDecision, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.state != StateBaking {
		return RolloutDecision{}, ErrRolloutClosed
	}

	activeNodes := c.rings[c.currentRing]
	var failed []string
	for _, nodeID := range activeNodes {
		h, ok := healthByNode[nodeID]
		if !ok || !h.Healthy {
			failed = append(failed, nodeID)
		}
	}

	if len(failed) > 0 {
		rollbackTargets := c.promotedNodesLocked()
		c.state = StateRolledBack
		c.rolledBackAt = c.now()
		return RolloutDecision{
			State:              StateRolledBack,
			CurrentRing:        c.currentRing,
			RollbackNodes:      rollbackTargets,
			FailedNodes:        failed,
			PreserveChromeData: true,
			Reason:             fmt.Sprintf("lease health failure in ring %d halted promotion and triggered A/B rollback", c.currentRing),
		}, nil
	}

	// Still inside bake window with healthy nodes: keep baking.
	if c.now().Sub(c.ringStarted) < c.bakeWindow {
		return RolloutDecision{
			State:              StateBaking,
			CurrentRing:        c.currentRing,
			PreserveChromeData: true,
			Reason:             fmt.Sprintf("ring %d healthy; bake window in progress", c.currentRing),
		}, nil
	}

	// Bake window succeeded; advance to next non-empty ring or complete rollout.
	for next := c.currentRing + 1; next <= Ring2; next++ {
		if len(c.rings[next]) > 0 {
			c.currentRing = next
			c.ringStarted = c.now()
			promoted := make([]string, len(c.rings[next]))
			copy(promoted, c.rings[next])
			return RolloutDecision{
				State:              StateBaking,
				CurrentRing:        c.currentRing,
				PromotedNodes:      promoted,
				PreserveChromeData: true,
				Reason:             fmt.Sprintf("promoted signed release %s to ring %d", c.manifest.Version, c.currentRing),
			}, nil
		}
	}

	c.state = StateCompleted
	return RolloutDecision{
		State:              StateCompleted,
		CurrentRing:        c.currentRing,
		PreserveChromeData: true,
		Reason:             fmt.Sprintf("signed release %s completed across all rings", c.manifest.Version),
	}, nil
}

// State returns the current rollout state and ring.
func (c *Controller) State() (RolloutState, Ring) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state, c.currentRing
}

func (c *Controller) promotedNodesLocked() []string {
	var out []string
	for r := Ring0; r <= c.currentRing; r++ {
		out = append(out, c.rings[r]...)
	}
	return out
}

// Snapshot captures serializable state for persisting and restoring a Controller.
type Snapshot struct {
	ID            string
	Manifest      ReleaseManifest
	Rings         map[Ring][]string
	CurrentRing   Ring
	State         RolloutState
	BakeWindow    time.Duration
	RingStartedAt *time.Time
	RolledBackAt  *time.Time
}

// Snapshot returns a concurrency-safe deep copy of the controller's current state.
func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	copiedRings := make(map[Ring][]string, 3)
	for _, r := range []Ring{Ring0, Ring1, Ring2} {
		nodes := c.rings[r]
		cp := make([]string, len(nodes))
		copy(cp, nodes)
		copiedRings[r] = cp
	}

	manifestCopy := c.manifest
	if c.manifest.Signature != nil {
		sigCopy := make([]byte, len(c.manifest.Signature))
		copy(sigCopy, c.manifest.Signature)
		manifestCopy.Signature = sigCopy
	}

	var ringStarted *time.Time
	if !c.ringStarted.IsZero() {
		t := c.ringStarted.UTC()
		ringStarted = &t
	}
	var rolledBack *time.Time
	if !c.rolledBackAt.IsZero() {
		t := c.rolledBackAt.UTC()
		rolledBack = &t
	}

	return Snapshot{
		ID:            c.id,
		Manifest:      manifestCopy,
		Rings:         copiedRings,
		CurrentRing:   c.currentRing,
		State:         c.state,
		BakeWindow:    c.bakeWindow,
		RingStartedAt: ringStarted,
		RolledBackAt:  rolledBack,
	}
}

// RestoreController reconstructs a Controller from a persisted Snapshot.
func RestoreController(s Snapshot) (*Controller, error) {
	if s.ID == "" {
		return nil, errors.New("rollout id is required")
	}
	if s.CurrentRing < Ring0 || s.CurrentRing > Ring2 {
		return nil, fmt.Errorf("invalid canary ring %d", s.CurrentRing)
	}
	switch s.State {
	case StatePending, StateBaking, StateCompleted, StateRolledBack:
	default:
		return nil, fmt.Errorf("invalid rollout state %q", s.State)
	}
	if len(s.Rings[Ring0]) == 0 {
		return nil, errors.New("ring 0 canary cohort must contain at least one node")
	}
	bakeWindow := s.BakeWindow
	if bakeWindow <= 0 {
		bakeWindow = 2 * time.Minute
	}

	copiedRings := make(map[Ring][]string, 3)
	for _, r := range []Ring{Ring0, Ring1, Ring2} {
		nodes := s.Rings[r]
		cp := make([]string, len(nodes))
		copy(cp, nodes)
		copiedRings[r] = cp
	}
	manifestCopy := s.Manifest
	if s.Manifest.Signature != nil {
		sigCopy := make([]byte, len(s.Manifest.Signature))
		copy(sigCopy, s.Manifest.Signature)
		manifestCopy.Signature = sigCopy
	}

	var ringStarted time.Time
	if s.RingStartedAt != nil {
		ringStarted = s.RingStartedAt.UTC()
	}
	var rolledBack time.Time
	if s.RolledBackAt != nil {
		rolledBack = s.RolledBackAt.UTC()
	}

	return &Controller{
		id:           s.ID,
		manifest:     manifestCopy,
		rings:        copiedRings,
		currentRing:  s.CurrentRing,
		state:        s.State,
		bakeWindow:   bakeWindow,
		ringStarted:  ringStarted,
		rolledBackAt: rolledBack,
		now:          time.Now,
	}, nil
}
