package chrome

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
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
