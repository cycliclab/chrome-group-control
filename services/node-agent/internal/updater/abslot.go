package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	SlotA       = "slot-a"
	SlotB       = "slot-b"
	CurrentLink = "current"
)

var (
	ErrSignatureInvalid = errors.New("binary signature verification failed")
	ErrDigestMismatch   = errors.New("binary sha256 digest mismatch")
	ErrPathConflict     = errors.New("releases root must be decoupled from chrome profile/download directories")
)

// SignedBinary carries a staged binary payload and its cryptographic metadata.
type SignedBinary struct {
	BinaryName string
	Version    string
	Payload    []byte
	SHA256Hex  string
	Signature  []byte
}

// CanonicalPayload produces the signed message `<binary>|<version>|<sha256>`.
func (b SignedBinary) CanonicalPayload() []byte {
	return []byte(fmt.Sprintf("%s|%s|%s", b.BinaryName, b.Version, b.SHA256Hex))
}

// SlotManager manages atomic A/B slot switching under `/opt/cgc/releases/{slot-a,slot-b}`.
// It strictly operates only inside ReleasesRoot and never touches Chrome profile directories.
type SlotManager struct {
	ReleasesRoot string
	PubKey       ed25519.PublicKey
}

// NewSlotManager validates isolation between ReleasesRoot and Chrome data directories.
func NewSlotManager(releasesRoot string, pubKey ed25519.PublicKey, protectedChromeDirs ...string) (*SlotManager, error) {
	cleanRoot := filepath.Clean(releasesRoot)
	for _, protected := range protectedChromeDirs {
		if strings.TrimSpace(protected) == "" {
			continue
		}
		cleanProtected := filepath.Clean(protected)
		if cleanRoot == cleanProtected ||
			strings.HasPrefix(cleanRoot, cleanProtected+string(filepath.Separator)) ||
			strings.HasPrefix(cleanProtected, cleanRoot+string(filepath.Separator)) {
			return nil, fmt.Errorf("%w: %s overlaps %s", ErrPathConflict, cleanRoot, cleanProtected)
		}
	}
	return &SlotManager{
		ReleasesRoot: cleanRoot,
		PubKey:       pubKey,
	}, nil
}

// ActiveSlot returns the currently active slot ("slot-a" or "slot-b"), or "" if uninitialized.
func (m *SlotManager) ActiveSlot() (string, error) {
	linkPath := filepath.Join(m.ReleasesRoot, CurrentLink)
	target, err := os.Readlink(linkPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	base := filepath.Base(target)
	if base != SlotA && base != SlotB {
		return "", fmt.Errorf("unexpected current symlink target %q", target)
	}
	return base, nil
}

// InactiveSlot returns the standby slot opposite the active slot.
func (m *SlotManager) InactiveSlot() (string, error) {
	active, err := m.ActiveSlot()
	if err != nil {
		return "", err
	}
	if active == SlotA {
		return SlotB, nil
	}
	return SlotA, nil
}

// StageAndSwitch verifies the binary's SHA-256 digest and Ed25519 signature, writes it
// into the inactive slot, and atomically swaps the `current` symlink.
// Returns (newSlot, previousSlot, error).
func (m *SlotManager) StageAndSwitch(bin SignedBinary) (string, string, error) {
	if bin.BinaryName == "" || bin.Version == "" || len(bin.Payload) == 0 {
		return "", "", errors.New("binary metadata and payload are required")
	}
	sum := sha256.Sum256(bin.Payload)
	if hex.EncodeToString(sum[:]) != bin.SHA256Hex {
		return "", "", ErrDigestMismatch
	}
	if len(m.PubKey) != ed25519.PublicKeySize || len(bin.Signature) != ed25519.SignatureSize {
		return "", "", ErrSignatureInvalid
	}
	if !ed25519.Verify(m.PubKey, bin.CanonicalPayload(), bin.Signature) {
		return "", "", ErrSignatureInvalid
	}

	prevSlot, err := m.ActiveSlot()
	if err != nil {
		return "", "", err
	}
	targetSlot, err := m.InactiveSlot()
	if err != nil {
		return "", "", err
	}

	slotDir := filepath.Join(m.ReleasesRoot, targetSlot)
	if err := os.MkdirAll(slotDir, 0o755); err != nil {
		return "", "", fmt.Errorf("create slot dir: %w", err)
	}

	binPath := filepath.Join(slotDir, filepath.Base(bin.BinaryName))
	tmpBin := binPath + ".tmp"
	if err := os.WriteFile(tmpBin, bin.Payload, 0o755); err != nil {
		return "", "", fmt.Errorf("write staged binary: %w", err)
	}
	if err := os.Rename(tmpBin, binPath); err != nil {
		return "", "", fmt.Errorf("commit staged binary: %w", err)
	}

	if err := m.atomicSwapCurrent(targetSlot); err != nil {
		return "", "", err
	}
	return targetSlot, prevSlot, nil
}

// Rollback atomically switches `current` back to previousSlot without modifying Chrome data.
func (m *SlotManager) Rollback(previousSlot string) error {
	if previousSlot != SlotA && previousSlot != SlotB {
		return fmt.Errorf("invalid rollback slot %q", previousSlot)
	}
	slotDir := filepath.Join(m.ReleasesRoot, previousSlot)
	if _, err := os.Stat(slotDir); err != nil {
		return fmt.Errorf("rollback slot %q unavailable: %w", previousSlot, err)
	}
	return m.atomicSwapCurrent(previousSlot)
}

// StageSwitchAndVerify performs an A/B upgrade and runs healthCheck; if healthCheck fails
// and a previous slot exists, it automatically rolls back atomically.
func (m *SlotManager) StageSwitchAndVerify(bin SignedBinary, healthCheck func(activeSlot string) error) (string, bool, error) {
	newSlot, prevSlot, err := m.StageAndSwitch(bin)
	if err != nil {
		return "", false, err
	}
	if err := healthCheck(newSlot); err != nil {
		if prevSlot != "" {
			if rbErr := m.Rollback(prevSlot); rbErr != nil {
				return newSlot, false, fmt.Errorf("health check failed (%v) and rollback failed (%w)", err, rbErr)
			}
			return prevSlot, true, err
		}
		return newSlot, false, err
	}
	return newSlot, false, nil
}

func (m *SlotManager) atomicSwapCurrent(slot string) error {
	if err := os.MkdirAll(m.ReleasesRoot, 0o755); err != nil {
		return err
	}
	tmpLink := filepath.Join(m.ReleasesRoot, ".current.tmp")
	finalLink := filepath.Join(m.ReleasesRoot, CurrentLink)
	_ = os.Remove(tmpLink)
	if err := os.Symlink(slot, tmpLink); err != nil {
		return fmt.Errorf("create temp symlink: %w", err)
	}
	if err := os.Rename(tmpLink, finalLink); err != nil {
		_ = os.Remove(tmpLink)
		return fmt.Errorf("atomic rename current symlink: %w", err)
	}
	return nil
}
