package fingerprint

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// Sources are read in this fixed order. Missing files yield an empty string
// for that slot rather than an error — host hardening is layered, not all
// hosts expose every DMI attribute. The combined entropy must still suffice
// for AES-256.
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

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Derive returns a 32-byte AES-256 key derived from host identifiers using
// HKDF-SHA256. The salt+info domain-separates this key from other uses of
// the same identifiers.
func Derive(s Sources) ([]byte, error) {
	parts := []string{
		readTrim(s.MachineIDPath),
		readTrim(s.BoardSerialPath),
		readTrim(s.ProductUUIDPath),
		readTrim(s.SystemUUIDPath),
		readTrim(s.ChassisAssetTag),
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
func Fingerprint(s Sources) string {
	parts := []string{
		readTrim(s.MachineIDPath),
		readTrim(s.BoardSerialPath),
		readTrim(s.ProductUUIDPath),
	}
	h := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return fmt.Sprintf("%x", h[:6])
}
