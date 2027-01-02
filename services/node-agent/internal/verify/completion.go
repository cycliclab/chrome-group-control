package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultPollInterval = 100 * time.Millisecond

var (
	// ErrVerificationTimeout is returned when no matching artifact stabilizes before TimeoutSec or context deadline.
	ErrVerificationTimeout = errors.New("verify: completion verification timed out")
	// ErrInvalidSpec is returned when CompletionSpec is missing required fields or has an invalid glob pattern.
	ErrInvalidSpec = errors.New("verify: invalid completion spec")

	defaultExcludeSuffixes = []string{".crdownload", ".part", ".tmp"}
)

// CompletionSpec declaratively describes the local file condition that marks a task complete.
type CompletionSpec struct {
	WatchDir       string   `json:"watch_dir"`
	Glob           string   `json:"glob"`
	ExcludeSuffix  []string `json:"exclude_suffix,omitempty"`
	StableWindowMs int      `json:"stable_window_ms"`
	TimeoutSec     int      `json:"timeout_sec"`
}

// VerifiedArtifact describes a completed, stabilized local artifact with its SHA-256 digest.
type VerifiedArtifact struct {
	Path      string `json:"path"`
	Filename  string `json:"filename"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// FileFingerprint captures the size and nanosecond modification timestamp of a regular file
// so pre-existing unmodified files in a shared watch_dir are ignored during completion polling.
type FileFingerprint struct {
	Size        int64
	ModTimeNano int64
}

type fileObservation struct {
	size        int64
	modTime     time.Time
	stableSince time.Time
}

// SnapshotDir records the fingerprints of all regular, non-symlink files currently in dir.
// If dir does not exist yet, it returns an empty map and nil error.
func SnapshotDir(dir string) (map[string]FileFingerprint, error) {
	out := make(map[string]FileFingerprint)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("verify: snapshot dir %q: %w", dir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		out[name] = FileFingerprint{
			Size:        info.Size(),
			ModTimeNano: info.ModTime().UnixNano(),
		}
	}
	return out, nil
}

// VerifyCompletion polls spec.WatchDir for a regular, non-symlink file matching spec.Glob that is
// not excluded by spec.ExcludeSuffix (defaults to .crdownload, .part, .tmp), has size > 0,
// and keeps identical size and modification time for at least spec.StableWindowMs.
func VerifyCompletion(ctx context.Context, spec CompletionSpec, pollInterval time.Duration) (VerifiedArtifact, error) {
	return VerifyCompletionWithBaseline(ctx, spec, pollInterval, nil)
}

// VerifyCompletionWithBaseline behaves like VerifyCompletion while ignoring any file whose name,
// size, and nanosecond modification time match an entry in baseline.
func VerifyCompletionWithBaseline(
	ctx context.Context,
	spec CompletionSpec,
	pollInterval time.Duration,
	baseline map[string]FileFingerprint,
) (VerifiedArtifact, error) {
	if strings.TrimSpace(spec.WatchDir) == "" {
		return VerifiedArtifact{}, fmt.Errorf("%w: watch_dir is required", ErrInvalidSpec)
	}
	if strings.TrimSpace(spec.Glob) == "" {
		return VerifiedArtifact{}, fmt.Errorf("%w: glob is required", ErrInvalidSpec)
	}
	if _, err := filepath.Match(spec.Glob, ""); err != nil {
		return VerifiedArtifact{}, fmt.Errorf("%w: invalid glob %q: %w", ErrInvalidSpec, spec.Glob, err)
	}

	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}

	excludes := spec.ExcludeSuffix
	if len(excludes) == 0 {
		excludes = defaultExcludeSuffixes
	}

	stableWindow := time.Duration(0)
	if spec.StableWindowMs > 0 {
		stableWindow = time.Duration(spec.StableWindowMs) * time.Millisecond
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if spec.TimeoutSec > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, time.Duration(spec.TimeoutSec)*time.Second)
		defer cancel()
	}

	seen := make(map[string]fileObservation)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		artifact, found, err := scanOnce(spec.WatchDir, spec.Glob, excludes, stableWindow, seen, baseline, time.Now())
		if err != nil {
			return VerifiedArtifact{}, err
		}
		if found {
			return artifact, nil
		}

		select {
		case <-waitCtx.Done():
			if errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
				return VerifiedArtifact{}, fmt.Errorf("%w: %w", ErrVerificationTimeout, waitCtx.Err())
			}
			return VerifiedArtifact{}, waitCtx.Err()
		case <-ticker.C:
		}
	}
}

func scanOnce(
	watchDir string,
	pattern string,
	excludes []string,
	stableWindow time.Duration,
	seen map[string]fileObservation,
	baseline map[string]FileFingerprint,
	now time.Time,
) (VerifiedArtifact, bool, error) {
	resolvedWatchDir, err := filepath.EvalSymlinks(watchDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			clear(seen)
			return VerifiedArtifact{}, false, nil
		}
		return VerifiedArtifact{}, false, fmt.Errorf("verify: resolve watch_dir %q: %w", watchDir, err)
	}

	entries, err := os.ReadDir(watchDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			clear(seen)
			return VerifiedArtifact{}, false, nil
		}
		return VerifiedArtifact{}, false, fmt.Errorf("verify: read dir %q: %w", watchDir, err)
	}

	active := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if hasExcludedSuffix(name, excludes) {
			continue
		}
		matched, err := filepath.Match(pattern, name)
		if err != nil {
			return VerifiedArtifact{}, false, fmt.Errorf("%w: match glob %q: %w", ErrInvalidSpec, pattern, err)
		}
		if !matched {
			continue
		}

		fullPath := filepath.Join(watchDir, name)
		info, err := os.Lstat(fullPath)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() <= 0 {
			continue
		}

		resolvedFile, err := filepath.EvalSymlinks(fullPath)
		if err != nil {
			continue
		}
		if filepath.Dir(resolvedFile) != resolvedWatchDir {
			continue
		}

		if baseline != nil {
			if base, existed := baseline[name]; existed &&
				base.Size == info.Size() &&
				base.ModTimeNano == info.ModTime().UnixNano() {
				continue
			}
		}

		active[fullPath] = struct{}{}
		obs, exists := seen[fullPath]
		if !exists || obs.size != info.Size() || !obs.modTime.Equal(info.ModTime()) {
			obs = fileObservation{
				size:        info.Size(),
				modTime:     info.ModTime(),
				stableSince: now,
			}
			seen[fullPath] = obs
		}

		if now.Sub(obs.stableSince) < stableWindow {
			continue
		}

		digest, hashedSize, err := sha256File(fullPath)
		if err != nil {
			continue
		}
		if hashedSize != info.Size() {
			seen[fullPath] = fileObservation{
				size:        hashedSize,
				modTime:     info.ModTime(),
				stableSince: now,
			}
			continue
		}

		return VerifiedArtifact{
			Path:      fullPath,
			Filename:  name,
			SizeBytes: hashedSize,
			SHA256:    digest,
		}, true, nil
	}

	for p := range seen {
		if _, ok := active[p]; !ok {
			delete(seen, p)
		}
	}
	return VerifiedArtifact{}, false, nil
}

func hasExcludedSuffix(name string, excludes []string) bool {
	lower := strings.ToLower(name)
	for _, suffix := range excludes {
		s := strings.ToLower(strings.TrimSpace(suffix))
		if s != "" && strings.HasSuffix(lower, s) {
			return true
		}
	}
	return false
}

func sha256File(filePath string) (string, int64, error) {
	linfo, err := os.Lstat(filePath)
	if err != nil {
		return "", 0, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return "", 0, errors.New("verify: target is not a regular file")
	}

	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		return "", 0, errors.New("verify: target changed during open")
	}

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
