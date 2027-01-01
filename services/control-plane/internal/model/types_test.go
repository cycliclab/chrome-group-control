package model_test

import (
	"testing"

	"github.com/cycliclab/dsh-chrome-fleet/services/control-plane/internal/model"
)

func TestValidateJailedPath(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		prefixes []string
		want     string
		wantErr  bool
	}{
		{name: "exact prefix match", path: "/var/lib/cgc", prefixes: []string{"/var/lib/cgc"}, want: "/var/lib/cgc"},
		{name: "nested with trailing slash prefix", path: "/var/lib/cgc/profiles/n1", prefixes: []string{"/var/lib/cgc/"}, want: "/var/lib/cgc/profiles/n1"},
		{name: "prefix boundary bypass rejected", path: "/var/lib/cgc2/profile", prefixes: []string{"/var/lib/cgc"}, wantErr: true},
		{name: "root path rejected", path: "/", prefixes: []string{"/var/lib/cgc"}, wantErr: true},
		{name: "root prefix rejected", path: "/var/lib/cgc/p", prefixes: []string{"/"}, wantErr: true},
		{name: "mixed valid and root prefix rejected", path: "/var/lib/cgc/p", prefixes: []string{"/var/lib/cgc", "/"}, wantErr: true},
		{name: "empty path rejected", path: "   ", prefixes: []string{"/var/lib/cgc"}, wantErr: true},
		{name: "relative path rejected", path: "var/lib/cgc/p", prefixes: []string{"/var/lib/cgc"}, wantErr: true},
		{name: "null byte path rejected", path: "/var/lib/cgc/p\x00x", prefixes: []string{"/var/lib/cgc"}, wantErr: true},
		{name: "empty prefix in mixed list rejected", path: "/var/lib/cgc/p", prefixes: []string{"/var/lib/cgc", ""}, wantErr: true},
		{name: "relative prefix in mixed list rejected", path: "/var/lib/cgc/p", prefixes: []string{"/var/lib/cgc", "var/lib/cgc"}, wantErr: true},
		{name: "path traversal rejected", path: "/var/lib/cgc/../other", prefixes: []string{"/var/lib/cgc"}, wantErr: true},
		{name: "prefix traversal rejected", path: "/var/lib/cgc/p", prefixes: []string{"/var/lib/cgc/.."}, wantErr: true},
		{name: "sensitive /etc path rejected", path: "/etc/passwd", prefixes: []string{"/etc"}, wantErr: true},
		{name: "sensitive /root path rejected", path: "/root/.bashrc", prefixes: []string{"/root"}, wantErr: true},
		{name: "sensitive /proc path rejected", path: "/proc/1/environ", prefixes: []string{"/proc"}, wantErr: true},
		{name: "sensitive /sys path rejected", path: "/sys/class", prefixes: []string{"/sys"}, wantErr: true},
		{name: "sensitive /dev path rejected", path: "/dev/null", prefixes: []string{"/dev"}, wantErr: true},
		{name: "sensitive .ssh path rejected", path: "/home/alice/.ssh/id_rsa", prefixes: []string{"/home"}, wantErr: true},
		{name: "sensitive .ssh prefix rejected", path: "/home/alice/.ssh/keys", prefixes: []string{"/home/alice/.ssh"}, wantErr: true},
		{name: "default prefix allows /var/lib/cgc", path: "/var/lib/cgc/p", prefixes: nil, want: "/var/lib/cgc/p"},
		{name: "default prefix allows /home", path: "/home/u", prefixes: []string{}, want: "/home/u"},
		{name: "default prefix rejects /tmp", path: "/tmp/x", prefixes: nil, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := model.ValidateJailedPath(tc.path, tc.prefixes)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ValidateJailedPath(%q, %v) succeeded with %q, want error", tc.path, tc.prefixes, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateJailedPath(%q, %v) unexpected error: %v", tc.path, tc.prefixes, err)
			}
			if got != tc.want {
				t.Fatalf("ValidateJailedPath(%q, %v) = %q, want %q", tc.path, tc.prefixes, got, tc.want)
			}
		})
	}
}
