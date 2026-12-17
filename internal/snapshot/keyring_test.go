package snapshot

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestEnvironmentKeyUsesOSKeyringWhenAvailable(t *testing.T) {
	keyring.MockInit()
	defer keyring.MockRestore()
	state := t.TempDir()
	path := filepath.Join(state, "environment.key")
	key, err := loadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("keyring-backed key unexpectedly left fallback file: %v", err)
	}
	if kind, err := CheckEnvironmentKey(state); err != nil || kind != "OS keyring" {
		t.Fatalf("CheckEnvironmentKey = %q, %v", kind, err)
	}
}

func TestEnvironmentKeyFallsBackToRestrictedFile(t *testing.T) {
	keyring.MockInitWithError(errors.New("keyring unavailable"))
	defer keyring.MockRestore()
	state := t.TempDir()
	path := filepath.Join(state, "environment.key")
	key, err := loadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("fallback key permissions = %04o, want 0600", info.Mode().Perm())
	}
	if kind, err := CheckEnvironmentKey(state); err != nil || kind != "0600 fallback file" {
		t.Fatalf("CheckEnvironmentKey = %q, %v", kind, err)
	}
}
