package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// ProtocolVersion identifies the control-plane <-> agent/client wire contract.
const ProtocolVersion = "1"

const (
	MinTaskTimeoutSec = 5
	MaxTaskTimeoutSec = 3600
)

// TaskState represents the lifecycle state of a FleetTask.
type TaskState string

const (
	TaskQueued     TaskState = "queued"
	TaskDispatched TaskState = "dispatched"
	TaskRunning    TaskState = "running"
	TaskVerifying  TaskState = "verifying"
	TaskCompleted  TaskState = "completed"
	TaskFailed     TaskState = "failed"
	TaskExpired    TaskState = "expired"
)

// IsTerminal reports whether the task state is final and immutable.
func (s TaskState) IsTerminal() bool {
	switch s {
	case TaskCompleted, TaskFailed, TaskExpired:
		return true
	default:
		return false
	}
}

// CanTransition enforces the strictly monotonic task state machine.
// Terminal states never transition to any other state.
func CanTransition(from, to TaskState) bool {
	if from.IsTerminal() {
		return false
	}

	switch from {
	case TaskQueued:
		return to == TaskDispatched || to == TaskFailed || to == TaskExpired
	case TaskDispatched:
		return to == TaskRunning || to == TaskFailed || to == TaskExpired
	case TaskRunning:
		return to == TaskVerifying || to == TaskCompleted || to == TaskFailed || to == TaskExpired
	case TaskVerifying:
		return to == TaskCompleted || to == TaskFailed || to == TaskExpired
	default:
		return false
	}
}

const (
	NodeRoleWorker          = "worker"
	NodeRoleControllerLocal = "controller-local"
)

const (
	NodeStatusOnline   = "online"
	NodeStatusOffline  = "offline"
	NodeStatusDraining = "draining"
)

// CompletionSpec defines declarative local inotify/stat verification rules for a task.
type CompletionSpec struct {
	WatchDir       string   `json:"watch_dir"`
	Glob           string   `json:"glob"`
	ExcludeSuffix  []string `json:"exclude_suffix,omitempty"`
	StableWindowMs int      `json:"stable_window_ms"`
	TimeoutSec     int      `json:"timeout_sec"`
}

// Node represents a browser execution node managed by the control plane.
type Node struct {
	ID                string    `json:"id"`
	Hostname          string    `json:"hostname"`
	TailscaleTag      string    `json:"tailscale_tag"`
	Role              string    `json:"role"`
	Status            string    `json:"status"`
	FenceToken        int64     `json:"fence_token"`
	ChromeProfileDir  string    `json:"chrome_profile_dir"`
	ChromeDownloadDir string    `json:"chrome_download_dir"`
	Width             int       `json:"width"`
	Height            int       `json:"height"`
	GroupName         string    `json:"group_name"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// NodeConfig carries the effective path-jail configuration pushed to a worker node on lease renewal.
type NodeConfig struct {
	ChromeProfileDir    string   `json:"chrome_profile_dir"`
	ChromeDownloadDir   string   `json:"chrome_download_dir"`
	AllowedRootPrefixes []string `json:"allowed_root_prefixes"`
}

// NodeConfigUpdate carries optional mutable per-node configuration fields.
type NodeConfigUpdate struct {
	ChromeProfileDir  *string `json:"chrome_profile_dir,omitempty"`
	ChromeDownloadDir *string `json:"chrome_download_dir,omitempty"`
	GroupName         *string `json:"group_name,omitempty"`
}

// NodeLease tracks active lease ownership and fencing token state for a node.
type NodeLease struct {
	NodeID           string    `json:"node_id"`
	HolderID         string    `json:"holder_id"`
	FenceToken       int64     `json:"fence_token"`
	RenewTime        time.Time `json:"renew_time"`
	LeaseDurationSec int       `json:"lease_duration_sec"`
}

// FleetTask represents a single unit of work dispatched to a node.
type FleetTask struct {
	ID             string          `json:"id"`
	NodeID         string          `json:"node_id"`
	BatchID        string          `json:"batch_id,omitempty"`
	FenceToken     int64           `json:"fence_token"`
	State          TaskState       `json:"state"`
	Action         json.RawMessage `json:"action"`
	CompletionSpec *CompletionSpec `json:"completion_spec,omitempty"`
	Result         json.RawMessage `json:"result,omitempty"`
	ErrorMessage   string          `json:"error_message,omitempty"`
	CreatedBy      string          `json:"created_by"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// NodeFrame stores the latest captured static WebP viewport frame for a node.
type NodeFrame struct {
	NodeID      string    `json:"node_id"`
	Version     int64     `json:"version"`
	ContentType string    `json:"content_type"`
	Payload     []byte    `json:"payload"`
	SHA256      string    `json:"sha256"`
	CapturedAt  time.Time `json:"captured_at"`
}

// TaskArtifact records metadata for an artifact uploaded for a task.
type TaskArtifact struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"task_id"`
	NodeID     string    `json:"node_id"`
	Filename   string    `json:"filename"`
	StorageKey string    `json:"storage_key"`
	SizeBytes  int64     `json:"size_bytes"`
	SHA256     string    `json:"sha256"`
	UploadedAt time.Time `json:"uploaded_at"`
}

// FleetSettings holds global control-plane policy settings editable from DSH UI.
type FleetSettings struct {
	ControllerLocalEnabled bool      `json:"controller_local_enabled"`
	AnsibleBinPath         string    `json:"ansible_bin_path"`
	DefaultTaskTimeoutSec  int       `json:"default_task_timeout_sec"`
	AllowedRootPrefixes    []string  `json:"allowed_root_prefixes"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// AuditLog is an immutable append-only record of security-relevant actions.
type AuditLog struct {
	ID        int64           `json:"id"`
	ActorRole string          `json:"actor_role"`
	ActorID   string          `json:"actor_id"`
	Action    string          `json:"action"`
	TargetID  string          `json:"target_id"`
	Decision  string          `json:"decision"`
	Detail    json.RawMessage `json:"detail,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// CanaryRollout stores persisted state for a signed Ring 0 -> 1 -> 2 binary rollout.
type CanaryRollout struct {
	ID            string          `json:"id"`
	Component     string          `json:"component"`
	Version       string          `json:"version"`
	ArtifactURL   string          `json:"artifact_url"`
	SHA256Hex     string          `json:"sha256"`
	Signature     []byte          `json:"signature"`
	RingsJSON     json.RawMessage `json:"rings_json"`
	CurrentRing   int             `json:"current_ring"`
	State         string          `json:"state"`
	BakeWindowSec int             `json:"bake_window_sec"`
	RingStartedAt *time.Time      `json:"ring_started_at,omitempty"`
	RolledBackAt  *time.Time      `json:"rolled_back_at,omitempty"`
	RecordVersion int64           `json:"record_version"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

var defaultAllowedRootPrefixes = []string{"/var/lib/cgc", "/home"}

var sensitivePathPrefixes = []string{
	"/etc",
	"/root",
	"/proc",
	"/sys",
	"/dev",
	"/.ssh",
}

func validateAllowedRootPrefix(rawPrefix string) (string, error) {
	if strings.TrimSpace(rawPrefix) == "" {
		return "", errors.New("allowed_root_prefixes must not contain empty entries")
	}
	if strings.ContainsRune(rawPrefix, 0) {
		return "", errors.New("allowed_root_prefixes must not contain null bytes")
	}
	if !strings.HasPrefix(rawPrefix, "/") {
		return "", fmt.Errorf("allowed root prefix %q must be absolute", rawPrefix)
	}
	for _, seg := range strings.Split(rawPrefix, "/") {
		if seg == ".." {
			return "", fmt.Errorf("allowed root prefix %q must not contain traversal segments", rawPrefix)
		}
		if seg == ".ssh" {
			return "", fmt.Errorf("allowed root prefix %q must not reference .ssh directory", rawPrefix)
		}
	}
	cleaned := path.Clean(rawPrefix)
	if cleaned == "/" {
		return "", errors.New("allowed_root_prefixes must not contain root directory /")
	}
	for _, sensitive := range sensitivePathPrefixes {
		if isWithinPrefix(cleaned, sensitive) {
			return "", fmt.Errorf("allowed root prefix %q targets sensitive directory %q", cleaned, sensitive)
		}
	}
	return cleaned, nil
}

// ValidateFleetSettings enforces bounded timeouts and non-root, non-sensitive
// allowed_root_prefixes for global fleet settings.
func ValidateFleetSettings(s FleetSettings) error {
	if s.DefaultTaskTimeoutSec < MinTaskTimeoutSec || s.DefaultTaskTimeoutSec > MaxTaskTimeoutSec {
		return fmt.Errorf("default_task_timeout_sec must be between %d and %d", MinTaskTimeoutSec, MaxTaskTimeoutSec)
	}
	if len(s.AllowedRootPrefixes) == 0 {
		return errors.New("allowed_root_prefixes must not be empty")
	}
	for _, rawPrefix := range s.AllowedRootPrefixes {
		if _, err := validateAllowedRootPrefix(rawPrefix); err != nil {
			return err
		}
	}
	return nil
}

// ValidateJailedPath ensures rawPath is a clean absolute POSIX path without
// traversal segments, null bytes, or sensitive system directories, and that it
// resides under at least one validated prefix in allowedPrefixes.
func ValidateJailedPath(rawPath string, allowedPrefixes []string) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", errors.New("path must not be empty")
	}
	if strings.ContainsRune(rawPath, 0) {
		return "", errors.New("path must not contain null bytes")
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", errors.New("path must be absolute")
	}

	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", errors.New("path must not contain traversal segments")
		}
		if seg == ".ssh" {
			return "", errors.New("path must not reference .ssh directory")
		}
	}

	cleaned := path.Clean(rawPath)
	if cleaned == "/" {
		return "", errors.New("path must not be root directory /")
	}
	for _, sensitive := range sensitivePathPrefixes {
		if isWithinPrefix(cleaned, sensitive) {
			return "", fmt.Errorf("path %q targets sensitive directory %q", cleaned, sensitive)
		}
	}

	prefixes := allowedPrefixes
	if len(prefixes) == 0 {
		prefixes = defaultAllowedRootPrefixes
	}

	matched := false
	for _, rawPrefix := range prefixes {
		cleanPrefix, err := validateAllowedRootPrefix(rawPrefix)
		if err != nil {
			return "", err
		}
		if isWithinPrefix(cleaned, cleanPrefix) {
			matched = true
		}
	}
	if !matched {
		return "", fmt.Errorf("path %q is outside allowed root prefixes", cleaned)
	}
	return cleaned, nil
}

func isWithinPrefix(cleanedPath, cleanPrefix string) bool {
	if cleanPrefix == "/" {
		return false
	}
	return cleanedPath == cleanPrefix || strings.HasPrefix(cleanedPath, cleanPrefix+"/")
}
