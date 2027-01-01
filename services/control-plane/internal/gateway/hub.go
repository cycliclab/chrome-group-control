package gateway

import (
	"encoding/json"
	"errors"
	"sort"
	"sync"

	"github.com/cycliclab/chrome-group-control/services/control-plane/internal/model"
)

const DefaultQueueSize = 16

var (
	// ErrBackpressure is returned when a target node's outbound command buffer is full.
	ErrBackpressure = errors.New("node command queue full (backpressure)")
	// ErrNodeNotConnected is returned when a target node has no active outbound stream.
	ErrNodeNotConnected = errors.New("node not connected to gateway")
)

// DispatchedCommand is a single task command pushed over a node's outbound gateway channel.
type DispatchedCommand struct {
	TaskID         string                `json:"task_id"`
	NodeID         string                `json:"node_id"`
	FenceToken     int64                 `json:"fence_token"`
	Action         json.RawMessage       `json:"action"`
	CompletionSpec *model.CompletionSpec `json:"completion_spec,omitempty"`
}

type nodeSession struct {
	seq uint64
	ch  chan DispatchedCommand
}

// Hub manages per-node bounded outbound command channels with non-blocking backpressure.
type Hub struct {
	mu        sync.RWMutex
	queueSize int
	nextSeq   uint64
	sessions  map[string]nodeSession
}

// NewHub creates a Hub with per-node bounded buffers of queueSize.
func NewHub(queueSize int) *Hub {
	if queueSize <= 0 {
		queueSize = DefaultQueueSize
	}
	return &Hub{
		queueSize: queueSize,
		sessions:  make(map[string]nodeSession),
	}
}

// QueueSize returns the configured per-node buffer capacity.
func (h *Hub) QueueSize() int {
	return h.queueSize
}

// Register attaches a node to the hub and returns its receive-only command channel
// along with an idempotent unregister callback.
func (h *Hub) Register(nodeID string) (<-chan DispatchedCommand, func()) {
	ch := make(chan DispatchedCommand, h.queueSize)

	h.mu.Lock()
	h.nextSeq++
	seq := h.nextSeq
	if prev, ok := h.sessions[nodeID]; ok {
		close(prev.ch)
	}
	h.sessions[nodeID] = nodeSession{seq: seq, ch: ch}
	h.mu.Unlock()

	var once sync.Once
	unregister := func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			if cur, ok := h.sessions[nodeID]; ok && cur.seq == seq {
				delete(h.sessions, nodeID)
				close(cur.ch)
			}
		})
	}
	return ch, unregister
}

// Enqueue performs a non-blocking send of cmd to nodeID's bounded channel.
// One stalled node immediately returns ErrBackpressure without blocking healthy nodes.
func (h *Hub) Enqueue(nodeID string, cmd DispatchedCommand) error {
	h.mu.RLock()
	defer h.mu.RUnlock()

	sess, ok := h.sessions[nodeID]
	if !ok {
		return ErrNodeNotConnected
	}

	select {
	case sess.ch <- cmd:
		return nil
	default:
		return ErrBackpressure
	}
}

// ConnectedNodes returns a sorted snapshot of currently registered node IDs.
func (h *Hub) ConnectedNodes() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]string, 0, len(h.sessions))
	for id := range h.sessions {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
