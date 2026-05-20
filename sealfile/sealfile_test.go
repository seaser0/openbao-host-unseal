package sealfile

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func mustKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRoundtrip(t *testing.T) {
	key := mustKey(t)
	p := Payload{
		UnsealKeys:  []string{"share-a", "share-b", "share-c"},
		RootToken:   "hvs.testRoot",
		Fingerprint: "deadbeef",
	}
	path := filepath.Join(t.TempDir(), "keys.enc")
	if err := Seal(path, key, p); err != nil {
		t.Fatalf("seal: %v", err)
	}
	got, err := Open(path, key)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !reflect.DeepEqual(got, p) {
		t.Fatalf("roundtrip mismatch: got=%+v want=%+v", got, p)
	}
}

func TestWrongKeyFails(t *testing.T) {
	p := Payload{UnsealKeys: []string{"x"}}
	path := filepath.Join(t.TempDir(), "keys.enc")
	if err := Seal(path, mustKey(t), p); err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := Open(path, mustKey(t)); err == nil {
		t.Fatal("expected open with wrong key to fail")
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	key := mustKey(t)
	path := filepath.Join(t.TempDir(), "keys.enc")
	if err := Seal(path, key, Payload{UnsealKeys: []string{"x"}}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 0xff
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, key); err == nil {
		t.Fatal("expected open of tampered file to fail")
	}
}

func TestKeyWrongLength(t *testing.T) {
	if _, err := Open("/dev/null", []byte("short")); err == nil {
		t.Fatal("expected short key to fail")
	}
}
