package sealfile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Format on disk: magic(4) || version(1) || nonce(12) || ciphertext(...) || tag(16)
// ciphertext encrypts the JSON-encoded Payload.

const (
	magic       = "OBHU"
	version     = byte(1)
	nonceSize   = 12
	overheadGCM = 16
)

type Payload struct {
	UnsealKeys []string `json:"unseal_keys"`
	// RootToken is optional — only stored if the operator wants the binary
	// to also auto-login. Default workflow is unseal-only.
	RootToken string `json:"root_token,omitempty"`
	// Fingerprint is the host fingerprint hex digest at seal-time. Used by
	// the unsealer to detect host migrations and abort with a clear error.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// Seal encrypts p with key (32 bytes) and writes the result to path with
// mode 0600. Parent directory must exist.
func Seal(path string, key []byte, p Payload) error {
	if len(key) != 32 {
		return fmt.Errorf("seal: key must be 32 bytes, got %d", len(key))
	}
	plaintext, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)

	out := make([]byte, 0, len(magic)+1+nonceSize+len(ct))
	out = append(out, []byte(magic)...)
	out = append(out, version)
	out = append(out, nonce...)
	out = append(out, ct...)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(out); err != nil {
		return err
	}
	return f.Sync()
}

// Open reads and decrypts the file at path with key.
func Open(path string, key []byte) (Payload, error) {
	var p Payload
	if len(key) != 32 {
		return p, fmt.Errorf("open: key must be 32 bytes, got %d", len(key))
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if len(b) < len(magic)+1+nonceSize+overheadGCM {
		return p, fmt.Errorf("open: file too short (%d bytes)", len(b))
	}
	if string(b[:len(magic)]) != magic {
		return p, fmt.Errorf("open: bad magic")
	}
	if b[len(magic)] != version {
		return p, fmt.Errorf("open: unsupported version %d", b[len(magic)])
	}
	off := len(magic) + 1
	nonce := b[off : off+nonceSize]
	ct := b[off+nonceSize:]
	block, err := aes.NewCipher(key)
	if err != nil {
		return p, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return p, err
	}
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return p, fmt.Errorf("open: decrypt failed (wrong host? wrong key?): %w", err)
	}
	if err := json.Unmarshal(pt, &p); err != nil {
		return p, fmt.Errorf("open: unmarshal: %w", err)
	}
	return p, nil
}
