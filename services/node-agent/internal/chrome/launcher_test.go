package chrome

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestValidateJailedPathRejectsUnsafeInputs(t *testing.T) {
	jail := t.TempDir()
	cases := []struct {
		name     string
		path     string
		prefixes []string
	}{
		{"empty path", "", []string{jail}},
		{"relative path", "foo/bar", []string{jail}},
		{"null byte", jail + "/a\x00b", []string{jail}},
		{"traversal segment", jail + "/../etc/passwd", []string{jail}},
		{".ssh segment", jail + "/.ssh/id_rsa", []string{jail}},
		{"/etc", "/etc/passwd", []string{jail}},
		{"/root", "/root/.bashrc", []string{jail}},
		{"/proc", "/proc/self/environ", []string{jail}},
		{"/sys", "/sys/class", []string{jail}},
		{"/dev", "/dev/null", []string{jail}},
		{"root prefix", jail + "/ok", []string{"/"}},
		{"mixed valid and root prefix", jail + "/ok", []string{jail, "/"}},
		{"empty prefixes", jail + "/ok", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateJailedPath(tc.path, tc.prefixes)
			if !errors.Is(err, ErrInvalidPath) {
				t.Fatalf("expected ErrInvalidPath for %q (%v), got %v", tc.path, tc.prefixes, err)
			}
		})
	}
}

func TestValidateJailedPathBoundarySafety(t *testing.T) {
	base := t.TempDir()
	jail := filepath.Join(base, "jail")
	sibling := filepath.Join(base, "jail2")
	_ = os.MkdirAll(jail, 0o755)
	_ = os.MkdirAll(sibling, 0o755)

	if _, err := ValidateJailedPath(filepath.Join(sibling, "profile"), []string{jail}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected sibling boundary escape to fail, got %v", err)
	}
	got, err := ValidateJailedPath(filepath.Join(jail, "profile"), []string{jail})
	if err != nil {
		t.Fatalf("expected inside jail path to succeed, got %v", err)
	}
	if !hasPathPrefix(got, jail) {
		t.Fatalf("unexpected resolved path %q for jail %q", got, jail)
	}
}

func TestValidateJailedPathSymlinkProtection(t *testing.T) {
	base := t.TempDir()
	jail := filepath.Join(base, "jail")
	outside := filepath.Join(base, "outside")
	_ = os.MkdirAll(jail, 0o755)
	_ = os.MkdirAll(outside, 0o755)

	// Symlink to /etc
	etcLink := filepath.Join(jail, "etc_link")
	if err := os.Symlink("/etc", etcLink); err != nil {
		t.Fatalf("symlink /etc: %v", err)
	}
	if _, err := ValidateJailedPath(filepath.Join(etcLink, "passwd"), []string{jail}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected symlink to /etc to be rejected, got %v", err)
	}

	// Non-existent child under symlink escaping jail
	escapeLink := filepath.Join(jail, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Fatalf("symlink outside: %v", err)
	}
	if _, err := ValidateJailedPath(filepath.Join(escapeLink, "nonexistent", "sub"), []string{jail}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected non-existent child under escaping symlink to be rejected, got %v", err)
	}

	// Dangling symlink pointing into /etc
	danglingLink := filepath.Join(jail, "dangling")
	if err := os.Symlink("/etc/no-such-cgc-dir-xyz", danglingLink); err != nil {
		t.Fatalf("symlink dangling: %v", err)
	}
	if _, err := ValidateJailedPath(filepath.Join(danglingLink, "child"), []string{jail}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected dangling symlink to be rejected, got %v", err)
	}

	// Non-existent child inside real jail succeeds
	newChild := filepath.Join(jail, "new", "profile", "Default")
	got, err := ValidateJailedPath(newChild, []string{jail})
	if err != nil {
		t.Fatalf("expected non-existent child inside jail to succeed, got %v", err)
	}
	if !hasPathPrefix(got, jail) {
		t.Fatalf("unexpected resolved child %q", got)
	}

	// Symlinked allowed prefix resolves cleanly
	prefixLink := filepath.Join(base, "jail_link")
	if err := os.Symlink(jail, prefixLink); err != nil {
		t.Fatalf("symlink prefix: %v", err)
	}
	if _, err := ValidateJailedPath(filepath.Join(jail, "p"), []string{prefixLink}); err != nil {
		t.Fatalf("expected symlinked prefix match to succeed, got %v", err)
	}
}

func TestBuildLaunchEnvInjectsAndOverridesX11Vars(t *testing.T) {
	base := []string{"PATH=/usr/bin", "DISPLAY=:0", "XAUTHORITY=/old/xauth"}
	got := buildLaunchEnv(base, ":99", "/run/cgc-selkies/Xauthority")

	var displays, xauths []string
	for _, kv := range got {
		if strings.HasPrefix(kv, "DISPLAY=") {
			displays = append(displays, kv)
		}
		if strings.HasPrefix(kv, "XAUTHORITY=") {
			xauths = append(xauths, kv)
		}
	}
	if len(displays) != 1 || displays[0] != "DISPLAY=:99" {
		t.Fatalf("expected single overridden DISPLAY=:99, got %v", displays)
	}
	if len(xauths) != 1 || xauths[0] != "XAUTHORITY=/run/cgc-selkies/Xauthority" {
		t.Fatalf("expected single overridden XAUTHORITY, got %v", xauths)
	}

	t.Setenv("DISPLAY", ":42")
	t.Setenv("XAUTHORITY", "/tmp/test.xauth")
	gotFallback := buildLaunchEnv([]string{"PATH=/usr/bin"}, "", "")
	var sawDisp, sawXauth bool
	for _, kv := range gotFallback {
		if kv == "DISPLAY=:42" {
			sawDisp = true
		}
		if kv == "XAUTHORITY=/tmp/test.xauth" {
			sawXauth = true
		}
	}
	if !sawDisp || !sawXauth {
		t.Fatalf("expected env fallback DISPLAY=:42 & XAUTHORITY=/tmp/test.xauth, got %v", gotFallback)
	}
}

func TestStopForTaskKillsProcessGroupIgnoringSIGTERM(t *testing.T) {
	root := t.TempDir()
	profileDir := filepath.Join(root, "profile")
	downloadDir := filepath.Join(root, "downloads")
	parentPIDFile := filepath.Join(root, "parent.pid")
	childPIDFile := filepath.Join(root, "child.pid")
	scriptPath := filepath.Join(root, "stub-chrome.sh")

	script := "#!/bin/sh\n" +
		"trap '' TERM\n" +
		"echo $$ > " + parentPIDFile + "\n" +
		"sleep 30 &\n" +
		"echo $! > " + childPIDFile + "\n" +
		"wait\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write stub script: %v", err)
	}

	mgr := NewLifecycleManagerWithStopTimeout(nil, 150*time.Millisecond)
	if err := mgr.StartForTask(context.Background(), "pgid-test", TaskConfig{
		Binary:          scriptPath,
		ProfileDir:      profileDir,
		DownloadDir:     downloadDir,
		AllowedPrefixes: []string{root},
		Width:           800,
		Height:          600,
		Display:         ":99",
		XAuthority:      "/tmp/xauth",
	}); err != nil {
		t.Fatalf("StartForTask: %v", err)
	}

	readPID := func(path string) int {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			raw, err := os.ReadFile(path)
			if err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
					return pid
				}
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for PID file %s", path)
		return 0
	}

	pgid := readPID(parentPIDFile)
	childPID := readPID(childPIDFile)

	if mgr.ActiveCount() != 1 {
		t.Fatalf("expected ActiveCount == 1 while running, got %d", mgr.ActiveCount())
	}
	if err := syscall.Kill(-pgid, 0); err != nil {
		t.Fatalf("expected process group %d to be alive before StopForTask: %v", pgid, err)
	}

	start := time.Now()
	if err := mgr.StopForTask(context.Background(), "pgid-test"); err != nil {
		t.Fatalf("StopForTask: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < 120*time.Millisecond {
		t.Fatalf("expected SIGTERM grace period (~150ms) before SIGKILL, elapsed=%v", elapsed)
	}

	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected ActiveCount == 0 after StopForTask, got %d", mgr.ActiveCount())
	}

	// Verify leader was reaped (ESRCH) and child sleep process was killed (ESRCH or container-PID1 zombie 'Z').
	isDeadOrZombie := func(pid int) bool {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return true
		}
		raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			return errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
		}
		if idx := strings.LastIndexByte(string(raw), ')'); idx >= 0 && idx+2 < len(raw) {
			return raw[idx+2] == 'Z'
		}
		return false
	}

	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pgid, 0), syscall.ESRCH) && isDeadOrZombie(childPID) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := syscall.Kill(pgid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("expected ESRCH for group leader PID %d, got %v", pgid, err)
	}
	if !isDeadOrZombie(childPID) {
		t.Fatalf("expected child PID %d in process group -%d to be killed (ESRCH or Z)", childPID, pgid)
	}
}

func TestStopForTaskConcurrentSafe(t *testing.T) {
	root := t.TempDir()
	scriptPath := filepath.Join(root, "stub-sleep.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatalf("write stub script: %v", err)
	}

	mgr := NewLifecycleManagerWithStopTimeout(nil, 100*time.Millisecond)
	if err := mgr.StartForTask(context.Background(), "pgid-conc", TaskConfig{
		Binary:          scriptPath,
		ProfileDir:      filepath.Join(root, "p"),
		DownloadDir:     filepath.Join(root, "d"),
		AllowedPrefixes: []string{root},
		Width:           800,
		Height:          600,
	}); err != nil {
		t.Fatalf("StartForTask: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = mgr.StopForTask(context.Background(), "pgid-conc")
		}()
	}
	wg.Wait()
	if mgr.ActiveCount() != 0 {
		t.Fatalf("expected ActiveCount == 0 after concurrent StopForTask, got %d", mgr.ActiveCount())
	}
}
