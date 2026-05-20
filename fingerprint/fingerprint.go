package fingerprint

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// Sources are read in this fixed order. Missing files (ENOENT) contribute an
// empty slot — host hardening is layered, not all hosts expose every DMI
// attribute. Files that exist but are unreadable (EACCES) are a different
// story: returning empty for them silently makes the fingerprint depend on
// the caller's capabilities, so an identical host yields different
// fingerprints depending on `securityContext.capabilities` (issue #3). For
// those we propagate the error instead.
type Sources struct {
	MachineIDPath   string
	BoardSerialPath string
	ProductUUIDPath string
	SystemUUIDPath  string
	ChassisAssetTag string
}

// DefaultSources lists the well-known Linux paths. Bind-mount these from the
// host into the initContainer at the same paths.
func DefaultSources() Sources {
	return Sources{
		MachineIDPath:   "/etc/machine-id",
		BoardSerialPath: "/sys/class/dmi/id/board_serial",
		ProductUUIDPath: "/sys/class/dmi/id/product_uuid",
		SystemUUIDPath:  "/sys/class/dmi/id/product_serial",
		ChassisAssetTag: "/sys/class/dmi/id/chassis_asset_tag",
	}
}

// readTrim reads `path` and returns its trimmed content.
//   - (content, nil)        if readable
//   - ("",      nil)        if the file does not exist (ENOENT) — layered hosts
//   - ("",      err)        for any other error (most importantly EACCES).
//
// The EACCES case is the one issue #3 documents: when running under
// `capabilities.drop: ["ALL"]`, DMI files like /sys/class/dmi/id/product_uuid
// are mode 400 and return permission denied even for UID 0 in the container.
// Silently substituting an empty string makes Derive/Fingerprint non-
// deterministic across runtime contexts on the same host.
func readTrim(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// readAll reads the five source paths in canonical order and returns either
// all values or the first error encountered. Used by both Derive and
// Fingerprint so they observe the same inputs and either both succeed or
// both fail with the same diagnostic.
func readAll(s Sources) ([]string, error) {
	paths := []string{
		s.MachineIDPath,
		s.BoardSerialPath,
		s.ProductUUIDPath,
		s.SystemUUIDPath,
		s.ChassisAssetTag,
	}
	out := make([]string, len(paths))
	for i, p := range paths {
		v, err := readTrim(p)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// Derive returns a 32-byte AES-256 key derived from host identifiers using
// HKDF-SHA256. The salt+info domain-separates this key from other uses of
// the same identifiers.
func Derive(s Sources) ([]byte, error) {
	parts, err := readAll(s)
	if err != nil {
		return nil, fmt.Errorf("fingerprint: %w", err)
	}
	var nonEmpty int
	for _, p := range parts {
		if p != "" {
			nonEmpty++
		}
	}
	if nonEmpty < 2 {
		return nil, fmt.Errorf("fingerprint: need at least 2 host identifiers, found %d (paths: %+v)", nonEmpty, s)
	}
	ikm := []byte(strings.Join(parts, "\x1f"))
	salt := []byte("openbao-host-unseal/v1")
	info := []byte("aes-256-gcm/file-encryption-key")
	r := hkdf.New(sha256.New, ikm, salt, info)
	key := make([]byte, 32)
	if _, err := r.Read(key); err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	return key, nil
}

// Fingerprint returns a short hex digest of the host identifiers for logging
// (does NOT leak the derived key). Useful to detect host migrations.
//
// Returns an error under the same conditions as Derive — see issue #3 for
// why permission-denied is surfaced rather than swallowed.
func Fingerprint(s Sources) (string, error) {
	parts, err := readAll(s)
	if err != nil {
		return "", fmt.Errorf("fingerprint: %w", err)
	}
	// Hash only the three identifiers most likely to be present; the others
	// would make this digest churn under benign hardware swaps. Derive uses
	// all five — they don't need to agree.
	h := sha256.Sum256([]byte(strings.Join(parts[:3], "\x1f")))
	return fmt.Sprintf("%x", h[:6]), nil
}
