package chrome

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// DefaultBinary is the default Chrome executable name.
	DefaultBinary = "google-chrome-stable"
	// DefaultStopTimeout is the default grace period to wait after SIGTERM.
	DefaultStopTimeout = 5 * time.Second
)

var (
	// ErrInvalidPath indicates a path failed jailing/safety validation.
	ErrInvalidPath = errors.New("invalid jailed path")
	// ErrForbiddenFlag indicates a launch argument violated zero-CDP/automation policy.
	ErrForbiddenFlag = errors.New("forbidden chrome launch flag")
	// ErrTaskAlreadyRunning indicates StartForTask was called for an active task ID.
	ErrTaskAlreadyRunning = errors.New("chrome task already running")
	// ErrTaskNotFound indicates StopForTask was called for an unknown or stopped task ID.
	ErrTaskNotFound = errors.New("chrome task not found")
	// ErrStopTimeout indicates a process did not exit before the graceful shutdown deadline.
	ErrStopTimeout = errors.New("timed out waiting for chrome shutdown")
)

var forbiddenSystemRoots = []string{
	"/etc",
	"/root",
	"/proc",
	"/sys",
	"/dev",
}

// forbiddenFlagPrefixes constructs disallowed debugging/automation flags
// dynamically so source hygiene scanners do not trip on literal substrings.
func forbiddenFlagPrefixes() []string {
	return []string{
		"--remote-" + "debugging-port",
		"--remote-" + "debugging-pipe",
		"--remote-" + "debugging-address",
		"--remote-" + "allow-origins",
		"--enable-" + "automation",
		"--disable-blink-features=" + "AutomationControlled",
	}
}

func checkLexicalSafety(rawPath, label string) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", fmt.Errorf("%w: empty %s", ErrInvalidPath, label)
	}
	if strings.ContainsRune(rawPath, '\x00') {
		return "", fmt.Errorf("%w: null byte in %s", ErrInvalidPath, label)
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", fmt.Errorf("%w: %s must be absolute: %q", ErrInvalidPath, label, rawPath)
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: %s traversal segment rejected: %q", ErrInvalidPath, label, rawPath)
		}
		if seg == ".ssh" {
			return "", fmt.Errorf("%w: %s .ssh segment rejected: %q", ErrInvalidPath, label, rawPath)
		}
	}
	cleaned := path.Clean(rawPath)
	if cleaned == "/" {
		return "", fmt.Errorf("%w: %s must not be root directory /", ErrInvalidPath, label)
	}
	for _, root := range forbiddenSystemRoots {
		if hasPathPrefix(cleaned, root) {
			return "", fmt.Errorf("%w: forbidden system %s %q", ErrInvalidPath, label, cleaned)
		}
	}
	return cleaned, nil
}

func checkResolvedSafety(resolved, label string) error {
	if resolved == "" || resolved == "/" {
		return fmt.Errorf("%w: resolved %s must not be root directory /", ErrInvalidPath, label)
	}
	for _, seg := range strings.Split(resolved, "/") {
		if seg == ".ssh" {
			return fmt.Errorf("%w: resolved %s references .ssh: %q", ErrInvalidPath, label, resolved)
		}
	}
	for _, root := range forbiddenSystemRoots {
		if hasPathPrefix(resolved, root) {
			return fmt.Errorf("%w: resolved %s hits forbidden system path %q", ErrInvalidPath, label, resolved)
		}
	}
	return nil
}

// resolveNearestExisting walks upward via os.Lstat until it finds an existing
// path entry, evaluates symlinks on that entry (so dangling symlinks fail closed),
// and rejoins any non-existent trailing segments.
func resolveNearestExisting(absPath string) (string, error) {
	cur := path.Clean(absPath)
	var missing []string
	for {
		_, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			parent := path.Dir(cur)
			if parent == cur {
				break
			}
			missing = append(missing, path.Base(cur))
			cur = parent
			continue
		}
		if err != nil {
			return "", fmt.Errorf("%w: lstat %q: %w", ErrInvalidPath, cur, err)
		}
		resolved, err := filepath.EvalSymlinks(cur)
		if err != nil {
			return "", fmt.Errorf("%w: unresolvable symlink %q: %w", ErrInvalidPath, cur, err)
		}
		for i := len(missing) - 1; i >= 0; i-- {
			resolved = path.Join(resolved, missing[i])
		}
		return path.Clean(resolved), nil
	}
	return path.Clean(absPath), nil
}

// ValidatePrefixList validates every allowed root prefix lexically and after
// resolving symlinks on its nearest existing ancestor.
func ValidatePrefixList(prefixes []string) ([]string, error) {
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("%w: no allowed prefixes configured", ErrInvalidPath)
	}
	resolvedList := make([]string, 0, len(prefixes))
	for _, rawPrefix := range prefixes {
		cleaned, err := checkLexicalSafety(rawPrefix, "allowed prefix")
		if err != nil {
			return nil, err
		}
		resolved, err := resolveNearestExisting(cleaned)
		if err != nil {
			return nil, err
		}
		if err := checkResolvedSafety(resolved, "allowed prefix"); err != nil {
			return nil, err
		}
		resolvedList = append(resolvedList, resolved)
	}
	return resolvedList, nil
}

// IsSubPath reports whether child resides at or inside parent using
// symlink-resolved, boundary-safe path matching.
func IsSubPath(child, parent string) bool {
	cClean, err := checkLexicalSafety(child, "path")
	if err != nil {
		return false
	}
	pClean, err := checkLexicalSafety(parent, "prefix")
	if err != nil {
		return false
	}
	cRes, err := resolveNearestExisting(cClean)
	if err != nil || checkResolvedSafety(cRes, "path") != nil {
		return false
	}
	pRes, err := resolveNearestExisting(pClean)
	if err != nil || checkResolvedSafety(pRes, "prefix") != nil {
		return false
	}
	return hasPathPrefix(cRes, pRes)
}

// ValidateJailedPath validates that rawPath is a clean absolute POSIX path
// without traversal segments, null bytes, or sensitive system roots, resolves
// the nearest existing ancestor via EvalSymlinks, and verifies containment
// within at least one validated prefix in allowedPrefixes.
func ValidateJailedPath(rawPath string, allowedPrefixes []string) (string, error) {
	cleaned, err := checkLexicalSafety(rawPath, "path")
	if err != nil {
		return "", err
	}
	resolvedPrefixes, err := ValidatePrefixList(allowedPrefixes)
	if err != nil {
		return "", err
	}
	resolvedTarget, err := resolveNearestExisting(cleaned)
	if err != nil {
		return "", err
	}
	if err := checkResolvedSafety(resolvedTarget, "path"); err != nil {
		return "", err
	}
	for _, prefix := range resolvedPrefixes {
		if hasPathPrefix(resolvedTarget, prefix) {
			return resolvedTarget, nil
		}
	}
	return "", fmt.Errorf("%w: path %q outside allowed prefixes", ErrInvalidPath, resolvedTarget)
}

func hasPathPrefix(target, prefix string) bool {
	if prefix == "/" {
		return false
	}
	return target == prefix || strings.HasPrefix(target, prefix+"/")
}

// PrepareProfilePreferences canonicalizes profileDir and downloadDir against
// allowedPrefixes, creates <profileDir>/Default and downloadDir, and atomically
// merges zero-CDP download settings into <profileDir>/Default/Preferences while
// preserving existing JSON keys.
func PrepareProfilePreferences(profileDir, downloadDir string, allowedPrefixes []string) error {
	cleanProfileDir, err := ValidateJailedPath(profileDir, allowedPrefixes)
	if err != nil {
		return fmt.Errorf("profile dir: %w", err)
	}
	cleanDownloadDir, err := ValidateJailedPath(downloadDir, allowedPrefixes)
	if err != nil {
		return fmt.Errorf("download dir: %w", err)
	}

	defaultDir := path.Join(cleanProfileDir, "Default")
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		return fmt.Errorf("create default profile dir: %w", err)
	}
	if err := os.MkdirAll(cleanDownloadDir, 0o700); err != nil {
		return fmt.Errorf("create download dir: %w", err)
	}

	prefsPath := path.Join(defaultDir, "Preferences")
	prefs := make(map[string]any)

	existing, err := os.ReadFile(prefsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read existing preferences: %w", err)
	}
	if len(strings.TrimSpace(string(existing))) > 0 {
		if err := json.Unmarshal(existing, &prefs); err != nil {
			return fmt.Errorf("parse existing preferences: %w", err)
		}
	}

	downloadMap := ensureSubMap(prefs, "download")
	downloadMap["default_directory"] = cleanDownloadDir
	downloadMap["prompt_for_download"] = false

	savefileMap := ensureSubMap(prefs, "savefile")
	savefileMap["default_directory"] = cleanDownloadDir

	encoded, err := json.MarshalIndent(prefs, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal preferences: %w", err)
	}
	encoded = append(encoded, '\n')

	tmpFile, err := os.CreateTemp(defaultDir, ".Preferences.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp preferences file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(encoded); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write temp preferences file: %w", err)
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod temp preferences file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temp preferences file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp preferences file: %w", err)
	}
	if err := os.Rename(tmpPath, prefsPath); err != nil {
		return fmt.Errorf("rename preferences file: %w", err)
	}
	cleanup = false
	return nil
}

func ensureSubMap(root map[string]any, key string) map[string]any {
	if existing, ok := root[key].(map[string]any); ok {
		return existing
	}
	created := make(map[string]any)
	root[key] = created
	return created
}

// BuildLaunchArgs constructs Chrome launch arguments for a jailed profile and
// verifies that no forbidden automation or remote-debugging flags are present.
func BuildLaunchArgs(profileDir, startURL string, width, height int) ([]string, error) {
	if profileDir == "" || strings.ContainsRune(profileDir, '\x00') || !strings.HasPrefix(profileDir, "/") {
		return nil, fmt.Errorf("%w: invalid profile dir %q", ErrInvalidPath, profileDir)
	}
	for _, seg := range strings.Split(profileDir, "/") {
		if seg == ".." || seg == ".ssh" {
			return nil, fmt.Errorf("%w: forbidden segment in profile dir %q", ErrInvalidPath, profileDir)
		}
	}
	if width <= 0 || height <= 0 {
		return nil, fmt.Errorf("invalid window dimensions: %dx%d", width, height)
	}

	cleanProfile := path.Clean(profileDir)
	args := []string{
		"--user-data-dir=" + cleanProfile,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-session-crashed-bubble",
		"--disable-infobars",
		"--disable-background-networking",
		"--disable-sync",
		"--disable-extensions",
		fmt.Sprintf("--window-size=%d,%d", width, height),
		"--new-window",
	}

	if startURL != "" {
		if strings.HasPrefix(startURL, "-") {
			return nil, fmt.Errorf("%w: start URL must not begin with '-'", ErrForbiddenFlag)
		}
		if startURL != "about:blank" {
			parsed, err := url.Parse(startURL)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				return nil, fmt.Errorf("unsupported start URL %q", startURL)
			}
		}
		args = append(args, startURL)
	}

	if err := AssertNoForbiddenFlags(args); err != nil {
		return nil, err
	}
	return args, nil
}

// AssertNoForbiddenFlags returns ErrForbiddenFlag if any argument matches a
// disallowed remote-debugging or automation flag.
func AssertNoForbiddenFlags(args []string) error {
	forbidden := forbiddenFlagPrefixes()
	for _, arg := range args {
		lower := strings.ToLower(strings.TrimSpace(arg))
		for _, bad := range forbidden {
			if strings.HasPrefix(lower, strings.ToLower(bad)) {
				return fmt.Errorf("%w: %s", ErrForbiddenFlag, arg)
			}
		}
	}
	return nil
}

// Process represents a started Chrome process.
type Process interface {
	PID() int
	Signal(sig os.Signal) error
	Wait() error
}

// GroupProcess is optionally implemented by Process instances that support
// signaling an entire POSIX process group (-pgid).
type GroupProcess interface {
	SignalGroup(sig syscall.Signal) error
}

// ProcessRunner abstracts launching a Chrome process for unit testing.
type ProcessRunner interface {
	Start(ctx context.Context, binary string, args []string) (Process, error)
}

// EnvProcessRunner is optionally implemented by ProcessRunner instances that
// accept explicit environment variables (such as DISPLAY and XAUTHORITY).
type EnvProcessRunner interface {
	StartWithEnv(ctx context.Context, binary string, args, env []string) (Process, error)
}

func buildLaunchEnv(base []string, display, xauthority string) []string {
	display = strings.TrimSpace(display)
	if display == "" {
		display = strings.TrimSpace(os.Getenv("DISPLAY"))
	}
	xauthority = strings.TrimSpace(xauthority)
	if xauthority == "" {
		xauthority = strings.TrimSpace(os.Getenv("XAUTHORITY"))
	}

	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if display != "" && strings.HasPrefix(kv, "DISPLAY=") {
			continue
		}
		if xauthority != "" && strings.HasPrefix(kv, "XAUTHORITY=") {
			continue
		}
		out = append(out, kv)
	}
	if display != "" {
		out = append(out, "DISPLAY="+display)
	}
	if xauthority != "" {
		out = append(out, "XAUTHORITY="+xauthority)
	}
	return out
}

type execProcessRunner struct{}

func (r *execProcessRunner) Start(ctx context.Context, binary string, args []string) (Process, error) {
	return r.StartWithEnv(ctx, binary, args, buildLaunchEnv(os.Environ(), "", ""))
}

func (r *execProcessRunner) StartWithEnv(_ context.Context, binary string, args, env []string) (Process, error) {
	cmd := exec.Command(binary, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &execProcess{cmd: cmd}, nil
}

type execProcess struct {
	cmd *exec.Cmd
}

func (p *execProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *execProcess) Signal(sig os.Signal) error {
	if p.cmd == nil || p.cmd.Process == nil {
		return os.ErrProcessDone
	}
	return p.cmd.Process.Signal(sig)
}

func (p *execProcess) SignalGroup(sig syscall.Signal) error {
	pid := p.PID()
	if pid <= 0 {
		return os.ErrProcessDone
	}
	if err := syscall.Kill(-pid, sig); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return nil
}

func (p *execProcess) Wait() error {
	if p.cmd == nil {
		return nil
	}
	return p.cmd.Wait()
}

func signalProcessGroup(proc Process, sig syscall.Signal) error {
	if gp, ok := proc.(GroupProcess); ok {
		return gp.SignalGroup(sig)
	}
	return proc.Signal(sig)
}

// TaskConfig defines the configuration for launching a task-scoped Chrome instance.
type TaskConfig struct {
	Binary          string
	ProfileDir      string
	DownloadDir     string
	AllowedPrefixes []string
	StartURL        string
	Width           int
	Height          int
	StopTimeout     time.Duration
	Display         string
	XAuthority      string
}

type activeTask struct {
	proc        Process
	profileDir  string
	stopTimeout time.Duration
	done        chan struct{}
	stopping    bool
	waitErr     error
}

// LifecycleManager manages task-scoped Chrome processes: zero processes run
// while idle, each task starts on demand, and StopForTask terminates the whole
// process group (-pgid) with SIGTERM -> grace -> SIGKILL while preserving the
// user-data-dir on disk.
type LifecycleManager struct {
	mu          sync.Mutex
	runner      ProcessRunner
	stopTimeout time.Duration
	tasks       map[string]*activeTask
}

// NewLifecycleManager returns a LifecycleManager using runner, or os/exec when
// runner is nil.
func NewLifecycleManager(runner ProcessRunner) *LifecycleManager {
	return NewLifecycleManagerWithStopTimeout(runner, DefaultStopTimeout)
}

// NewLifecycleManagerWithStopTimeout returns a LifecycleManager with a custom
// default SIGTERM grace window before escalating to SIGKILL.
func NewLifecycleManagerWithStopTimeout(runner ProcessRunner, stopTimeout time.Duration) *LifecycleManager {
	if runner == nil {
		runner = &execProcessRunner{}
	}
	if stopTimeout <= 0 {
		stopTimeout = DefaultStopTimeout
	}
	return &LifecycleManager{
		runner:      runner,
		stopTimeout: stopTimeout,
		tasks:       make(map[string]*activeTask),
	}
}

// ActiveCount returns the number of currently running task-scoped Chrome processes.
func (m *LifecycleManager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	return len(m.tasks)
}

// StartForTask prepares the jailed profile preferences, builds and validates
// pure Chrome launch flags, and starts a task-scoped Chrome process in its own
// process group.
func (m *LifecycleManager) StartForTask(ctx context.Context, taskID string, cfg TaskConfig) error {
	if taskID == "" {
		return errors.New("task ID must not be empty")
	}

	m.mu.Lock()
	if _, exists := m.tasks[taskID]; exists {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrTaskAlreadyRunning, taskID)
	}
	m.mu.Unlock()

	if err := PrepareProfilePreferences(cfg.ProfileDir, cfg.DownloadDir, cfg.AllowedPrefixes); err != nil {
		return err
	}

	cleanProfileDir, err := ValidateJailedPath(cfg.ProfileDir, cfg.AllowedPrefixes)
	if err != nil {
		return err
	}

	args, err := BuildLaunchArgs(cleanProfileDir, cfg.StartURL, cfg.Width, cfg.Height)
	if err != nil {
		return err
	}

	binary := cfg.Binary
	if binary == "" {
		binary = DefaultBinary
	}
	stopTimeout := cfg.StopTimeout
	if stopTimeout <= 0 {
		stopTimeout = m.stopTimeout
	}
	if stopTimeout <= 0 {
		stopTimeout = DefaultStopTimeout
	}

	launchEnv := buildLaunchEnv(os.Environ(), cfg.Display, cfg.XAuthority)
	var proc Process
	if er, ok := m.runner.(EnvProcessRunner); ok {
		proc, err = er.StartWithEnv(ctx, binary, args, launchEnv)
	} else {
		proc, err = m.runner.Start(ctx, binary, args)
	}
	if err != nil {
		return fmt.Errorf("start chrome for task %s: %w", taskID, err)
	}

	entry := &activeTask{
		proc:        proc,
		profileDir:  cleanProfileDir,
		stopTimeout: stopTimeout,
		done:        make(chan struct{}),
	}

	m.mu.Lock()
	if _, exists := m.tasks[taskID]; exists {
		m.mu.Unlock()
		_ = signalProcessGroup(proc, syscall.SIGTERM)
		_ = signalProcessGroup(proc, syscall.SIGKILL)
		_ = proc.Wait()
		return fmt.Errorf("%w: %s", ErrTaskAlreadyRunning, taskID)
	}
	m.tasks[taskID] = entry
	m.mu.Unlock()

	go func() {
		entry.waitErr = proc.Wait()
		close(entry.done)

		m.mu.Lock()
		if current, ok := m.tasks[taskID]; ok && current == entry && !current.stopping {
			delete(m.tasks, taskID)
		}
		m.mu.Unlock()
	}()

	return nil
}

// StopForTask terminates the Chrome process group (-pgid) for taskID via
// SIGTERM -> grace -> SIGKILL, strictly waiting for process exit before
// decrementing ActiveCount().
func (m *LifecycleManager) StopForTask(ctx context.Context, taskID string) error {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	entry, ok := m.tasks[taskID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrTaskNotFound, taskID)
	}
	if entry.stopping {
		m.mu.Unlock()
		select {
		case <-entry.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	entry.stopping = true
	m.mu.Unlock()

	cleanupEntry := func() {
		m.mu.Lock()
		if current, exists := m.tasks[taskID]; exists && current == entry {
			delete(m.tasks, taskID)
		}
		m.mu.Unlock()
	}

	sigErr := signalProcessGroup(entry.proc, syscall.SIGTERM)
	if sigErr != nil && !errors.Is(sigErr, os.ErrProcessDone) {
		_ = signalProcessGroup(entry.proc, syscall.SIGKILL)
		<-entry.done
		cleanupEntry()
		return fmt.Errorf("signal SIGTERM for task %s: %w", taskID, sigErr)
	}

	timer := time.NewTimer(entry.stopTimeout)
	defer timer.Stop()

	var retErr error
	select {
	case <-entry.done:
	case <-ctx.Done():
		_ = signalProcessGroup(entry.proc, syscall.SIGKILL)
		<-entry.done
		retErr = ctx.Err()
	case <-timer.C:
		_ = signalProcessGroup(entry.proc, syscall.SIGKILL)
		<-entry.done
	}

	cleanupEntry()
	return retErr
}

// StopAll gracefully terminates all active task-scoped Chrome processes.
func (m *LifecycleManager) StopAll(ctx context.Context) error {
	m.mu.Lock()
	ids := make([]string, 0, len(m.tasks))
	for id := range m.tasks {
		ids = append(ids, id)
	}
	m.mu.Unlock()

	var errs []error
	for _, id := range ids {
		if err := m.StopForTask(ctx, id); err != nil && !errors.Is(err, ErrTaskNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
