package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func signTestBinary(t *testing.T, priv ed25519.PrivateKey, version string, data []byte) SignedBinary {
	t.Helper()
	sum := sha256.Sum256(data)
	bin := SignedBinary{
		BinaryName: "cgc-node-agent",
		Version:    version,
		Payload:    data,
		SHA256Hex:  hex.EncodeToString(sum[:]),
	}
	bin.Signature = ed25519.Sign(priv, bin.CanonicalPayload())
	return bin
}

func TestABSlotAutomaticRollbackPreservesChromeProfiles(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}

	tmp := t.TempDir()
	releasesRoot := filepath.Join(tmp, "opt", "cgc", "releases")
	chromeProfileDir := filepath.Join(tmp, "var", "lib", "cgc", "profiles", "node-01")
	if err := os.MkdirAll(chromeProfileDir, 0o755); err != nil {
		t.Fatalf("mkdir chrome profile: %v", err)
	}
	sentinelFile := filepath.Join(chromeProfileDir, "Preferences")
	sentinelContent := `{"profile":{"name":"node-01-preserved"}}`
	if err := os.WriteFile(sentinelFile, []byte(sentinelContent), 0o600); err != nil {
		t.Fatalf("write chrome sentinel: %v", err)
	}

	mgr, err := NewSlotManager(releasesRoot, pub, chromeProfileDir)
	if err != nil {
		t.Fatalf("new slot manager: %v", err)
	}

	// Install v2.0.0 into slot-a (healthy baseline).
	v1 := signTestBinary(t, priv, "2.0.0", []byte("agent-v2.0.0"))
	active, rolledBack, err := mgr.StageSwitchAndVerify(v1, func(slot string) error {
		if slot != SlotA {
			t.Fatalf("expected initial slot-a, got %s", slot)
		}
		return nil
	})
	if err != nil || rolledBack || active != SlotA {
		t.Fatalf("initial install failed: active=%s rolledBack=%v err=%v", active, rolledBack, err)
	}

	// Attempt faulty v2.1.0 into slot-b -> healthCheck fails -> automatic rollback to slot-a.
	v2Bad := signTestBinary(t, priv, "2.1.0-bad", []byte("agent-v2.1.0-faulty"))
	activeAfter, rolledBack, err := mgr.StageSwitchAndVerify(v2Bad, func(slot string) error {
		if slot != SlotB {
			t.Fatalf("expected staged slot-b, got %s", slot)
		}
		return errors.New("simulated Ring 0 lease failure")
	})
	if err == nil {
		t.Fatalf("expected health check error on faulty release")
	}
	if !rolledBack || activeAfter != SlotA {
		t.Fatalf("expected automatic rollback to slot-a, got active=%s rolledBack=%v", activeAfter, rolledBack)
	}

	// Verify current symlink points back to slot-a and Chrome profile is untouched.
	cur, err := mgr.ActiveSlot()
	if err != nil || cur != SlotA {
		t.Fatalf("expected current symlink -> slot-a, got %q err=%v", cur, err)
	}
	gotSentinel, err := os.ReadFile(sentinelFile)
	if err != nil || string(gotSentinel) != sentinelContent {
		t.Fatalf("chrome profile was altered or removed: got=%q err=%v", string(gotSentinel), err)
	}
}

func TestABSlotRejectsOverlappingChromeProfileDir(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, err := NewSlotManager("/var/lib/cgc/profiles", pub, "/var/lib/cgc/profiles/node-a")
	if !errors.Is(err, ErrPathConflict) {
		t.Fatalf("expected ErrPathConflict, got %v", err)
	}
}
