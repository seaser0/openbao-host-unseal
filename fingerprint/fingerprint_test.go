package fingerprint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// helper: writes a file and returns its path.
func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func sources(machineID, boardSerial, productUUID, productSerial, chassisTag string) Sources {
	return Sources{
		MachineIDPath:   machineID,
		BoardSerialPath: boardSerial,
		ProductUUIDPath: productUUID,
		SystemUUIDPath:  productSerial,
		ChassisAssetTag: chassisTag,
	}
}

// Missing files (ENOENT) must be tolerated: the binary needs to work on
// hardened hosts that don't expose every DMI attribute. Derive succeeds as
// long as at least two sources are present.
func TestDerive_TolerantOfMissingFiles(t *testing.T) {
	d := t.TempDir()
	mid := writeFile(t, d, "machine-id", "d50c04f72cdc4965abd403b6787b2ed0\n", 0o644)
	uuid := writeFile(t, d, "product-uuid", "01234567-89ab-cdef-0123-456789abcdef\n", 0o644)
	// Other three paths intentionally non-existent.
	missing := filepath.Join(d, "does-not-exist")

	_, err := Derive(sources(mid, missing, uuid, missing, missing))
	if err != nil {
		t.Fatalf("expected ENOENT to be tolerated, got: %v", err)
	}
}

// Files that exist but can't be read (mode 0) must surface an error rather
// than be silently substituted with "" — issue #3.
func TestDerive_FailsLoudOnPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test relies on DAC; root bypasses permission checks")
	}
	d := t.TempDir()
	mid := writeFile(t, d, "machine-id", "d50c04f72cdc4965abd403b6787b2ed0\n", 0o644)
	uuid := writeFile(t, d, "product-uuid", "01234567-89ab-cdef-0123-456789abcdef\n", 0o644)
	// Mode 0 mimics /sys/class/dmi/id/board_serial under capabilities.drop:[ALL].
	locked := writeFile(t, d, "board-serial", "ABC123\n", 0o644)
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	missing := filepath.Join(d, "does-not-exist")

	_, err := Derive(sources(mid, locked, uuid, missing, missing))
	if err == nil {
		t.Fatal("expected EACCES to surface as an error, got nil")
	}
	if !strings.Contains(err.Error(), "board-serial") {
		t.Errorf("error should name the offending path, got: %v", err)
	}
}

// Identical inputs must produce identical fingerprints. This guards against
// any future refactor that introduces nondeterminism in the read order.
func TestFingerprint_Deterministic(t *testing.T) {
	d := t.TempDir()
	mid := writeFile(t, d, "machine-id", "d50c04f72cdc4965abd403b6787b2ed0\n", 0o644)
	uuid := writeFile(t, d, "product-uuid", "01234567-89ab-cdef-0123-456789abcdef\n", 0o644)
	missing := filepath.Join(d, "does-not-exist")

	s := sources(mid, missing, uuid, missing, missing)
	fp1, err := Fingerprint(s)
	if err != nil {
		t.Fatalf("Fingerprint #1: %v", err)
	}
	fp2, err := Fingerprint(s)
	if err != nil {
		t.Fatalf("Fingerprint #2: %v", err)
	}
	if fp1 != fp2 {
		t.Errorf("Fingerprint not deterministic: %s vs %s", fp1, fp2)
	}
}

// Fingerprint shares Derive's read path, so EACCES must surface there too.
// Without this, a caller who handles Derive's error but ignores
// Fingerprint's would still see an unstable identifier.
func TestFingerprint_FailsLoudOnPermissionDenied(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test relies on DAC; root bypasses permission checks")
	}
	d := t.TempDir()
	mid := writeFile(t, d, "machine-id", "d50c04f72cdc4965abd403b6787b2ed0\n", 0o644)
	locked := writeFile(t, d, "product-uuid", "01234567-89ab-cdef-0123-456789abcdef\n", 0o644)
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	missing := filepath.Join(d, "does-not-exist")

	_, err := Fingerprint(sources(mid, missing, locked, missing, missing))
	if err == nil {
		t.Fatal("expected EACCES to surface as an error, got nil")
	}
}
