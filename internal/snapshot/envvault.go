package snapshot

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zalando/go-keyring"
)

var envMagic = []byte("SGENV001")
var keyMu sync.Mutex

func encryptEnvironment(ctx context.Context, project string, patterns []string, keyPath, outPath string) (bool, string, error) {
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return false, "", err
	}
	var plain bytes.Buffer
	tw := tar.NewWriter(&plain)
	found := false
	err = filepath.WalkDir(project, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == project {
			return nil
		}
		rel, err := filepath.Rel(project, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if excludedPath(rel, []string{".git", ".tutela", "node_modules", "vendor"}) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !matchesAny(filepath.Base(path), patterns) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > 10<<20 {
			return fmt.Errorf("environment file %s exceeds 10 MiB", rel)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		header := &tar.Header{Name: rel, Mode: int64(info.Mode().Perm()), Size: int64(len(data)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
		found = true
		return nil
	})
	closeErr := tw.Close()
	if err != nil {
		return false, "", fmt.Errorf("collect environment files: %w", err)
	}
	if closeErr != nil {
		return false, "", fmt.Errorf("finish environment archive: %w", closeErr)
	}
	if !found {
		return false, "", nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false, "", fmt.Errorf("initialize environment encryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return false, "", fmt.Errorf("initialize environment encryption: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return false, "", fmt.Errorf("generate encryption nonce: %w", err)
	}
	ciphertext := aead.Seal(nil, nonce, plain.Bytes(), envMagic)
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return false, "", fmt.Errorf("create encrypted environment artifact: %w", err)
	}
	writeErr := func() error {
		if _, err := out.Write(envMagic); err != nil {
			return err
		}
		if err := binary.Write(out, binary.BigEndian, uint32(len(nonce))); err != nil {
			return err
		}
		if _, err := out.Write(nonce); err != nil {
			return err
		}
		_, err := out.Write(ciphertext)
		return err
	}()
	closeErr = out.Close()
	if writeErr != nil {
		return false, "", fmt.Errorf("write encrypted environment artifact: %w", writeErr)
	}
	if closeErr != nil {
		return false, "", fmt.Errorf("close encrypted environment artifact: %w", closeErr)
	}
	hash, err := fileSHA256(outPath)
	if err != nil {
		return false, "", err
	}
	return true, hash, nil
}

func decryptEnvironment(inPath, keyPath, project string) error {
	data, err := os.ReadFile(inPath)
	if err != nil {
		return fmt.Errorf("read encrypted environment artifact: %w", err)
	}
	plain, err := decryptEnvironmentData(data, keyPath)
	if err != nil {
		return err
	}
	return extractTar(bytes.NewReader(plain), project)
}

func decryptEnvironmentData(data []byte, keyPath string) ([]byte, error) {
	if len(data) < len(envMagic)+4 || !bytes.Equal(data[:len(envMagic)], envMagic) {
		return nil, errors.New("invalid environment artifact format")
	}
	nonceLen := binary.BigEndian.Uint32(data[len(envMagic) : len(envMagic)+4])
	nonceStart := len(envMagic) + 4
	if nonceLen == 0 || uint64(nonceLen) > uint64(len(data)-nonceStart) {
		return nil, errors.New("invalid environment artifact nonce")
	}
	key, err := readEnvironmentKey(keyPath)
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("environment encryption key has invalid length")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize environment decryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize environment decryption: %w", err)
	}
	nonceEnd := nonceStart + int(nonceLen)
	plain, err := aead.Open(nil, data[nonceStart:nonceEnd], data[nonceEnd:], envMagic)
	if err != nil {
		return nil, fmt.Errorf("decrypt environment artifact (key may be missing or invalid): %w", err)
	}
	return plain, nil
}

func readEnvironmentKey(path string) ([]byte, error) {
	service, account := keyringIdentity(path)
	if encoded, err := keyring.Get(service, account); err == nil {
		key, decodeErr := base64.RawStdEncoding.DecodeString(encoded)
		if decodeErr == nil && len(key) == 32 {
			return key, nil
		}
	}
	legacy := filepath.Join(filepath.Dir(path), "checkpoints", "environment.key")
	for _, candidate := range []string{path, legacy} {
		key, err := os.ReadFile(candidate)
		if err == nil {
			if len(key) != 32 {
				return nil, errors.New("environment encryption key has invalid length")
			}
			if keyring.Set(service, account, base64.RawStdEncoding.EncodeToString(key)) == nil {
				_ = os.Remove(candidate)
			} else if candidate != path {
				if err := writeKeyFile(path, key); err != nil {
					return nil, err
				}
				_ = os.Remove(candidate)
			}
			return key, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read environment encryption key: %w", err)
		}
	}
	return nil, fmt.Errorf("read environment encryption key: %w", os.ErrNotExist)
}

func loadOrCreateKey(path string) ([]byte, error) {
	keyMu.Lock()
	defer keyMu.Unlock()
	service, account := keyringIdentity(path)
	if encoded, err := keyring.Get(service, account); err == nil {
		if key, err := base64.RawStdEncoding.DecodeString(encoded); err == nil && len(key) == 32 {
			return key, nil
		}
	}
	legacy := filepath.Join(filepath.Dir(path), "checkpoints", "environment.key")
	for _, candidate := range []string{path, legacy} {
		key, err := os.ReadFile(candidate)
		if err == nil {
			for attempt := 0; len(key) != 32 && attempt < 50; attempt++ {
				time.Sleep(10 * time.Millisecond)
				key, err = os.ReadFile(candidate)
				if err != nil {
					return nil, fmt.Errorf("read environment encryption key: %w", err)
				}
			}
			if len(key) != 32 {
				return nil, errors.New("environment encryption key has invalid length")
			}
			if keyring.Set(service, account, base64.RawStdEncoding.EncodeToString(key)) == nil {
				if candidate != path {
					_ = os.Remove(candidate)
				}
				if candidate == path {
					_ = os.Remove(path)
				}
				return key, nil
			}
			if candidate != path {
				if err := writeKeyFile(path, key); err != nil {
					return nil, err
				}
				_ = os.Remove(candidate)
			}
			return key, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read environment encryption key: %w", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate environment encryption key: %w", err)
	}
	if keyring.Set(service, account, base64.RawStdEncoding.EncodeToString(key)) == nil {
		return key, nil
	}
	if err := writeKeyFile(path, key); err != nil {
		return nil, err
	}
	return key, nil
}

func writeKeyFile(path string, key []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		existing, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if len(existing) != 32 {
			return errors.New("environment encryption key has invalid length")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("create environment encryption key: %w", err)
	}
	if _, err := file.Write(key); err != nil {
		file.Close()
		return fmt.Errorf("write environment encryption key: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close environment encryption key: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("restrict environment encryption key permissions: %w", err)
	}
	return nil
}

func keyringIdentity(path string) (string, string) {
	absolute, _ := filepath.Abs(path)
	digest := sha256.Sum256([]byte(filepath.Clean(absolute)))
	return "Tutela CLI environment encryption", fmt.Sprintf("state-%x", digest[:])
}

func CheckEnvironmentKey(stateRoot string) (string, error) {
	path := filepath.Join(stateRoot, "environment.key")
	service, account := keyringIdentity(path)
	if encoded, err := keyring.Get(service, account); err == nil {
		key, decodeErr := base64.RawStdEncoding.DecodeString(encoded)
		if decodeErr == nil && len(key) == 32 {
			return "OS keyring", nil
		}
		return "", errors.New("OS keyring contains an invalid environment key")
	}
	for _, candidate := range []string{path, filepath.Join(stateRoot, "checkpoints", "environment.key")} {
		info, err := os.Stat(candidate)
		if err == nil {
			if info.IsDir() || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
				return "", fmt.Errorf("environment key %s must have 0600 permissions", candidate)
			}
			key, readErr := os.ReadFile(candidate)
			if readErr != nil {
				return "", readErr
			}
			if len(key) != 32 {
				return "", errors.New("environment encryption key has invalid length")
			}
			return "0600 fallback file", nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	return "", os.ErrNotExist
}

// CheckKeyringAvailability probes whether the native OS credential store is reachable.
func CheckKeyringAvailability() error {
	_, err := keyring.Get("Tutela CLI environment encryption", "tutela-doctor-probe")
	if err == nil || errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

func extractTar(reader io.Reader, target string) error {
	tr := tar.NewReader(reader)
	root, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve restore directory: %w", err)
	}
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read snapshot archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeDir {
			return fmt.Errorf("unsupported archive entry type for %q", header.Name)
		}
		if filepath.IsAbs(header.Name) || strings.Contains(header.Name, "\\") {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		dest := filepath.Join(root, filepath.FromSlash(header.Name))
		rel, err := filepath.Rel(root, dest)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("unsafe archive path %q", header.Name)
		}
		if err := ensureNoSymlinkParents(root, filepath.Dir(dest)); err != nil {
			return err
		}
		if header.Typeflag == tar.TypeDir {
			if err := ensureNoSymlinkParents(root, dest); err != nil {
				return err
			}
			if err := os.MkdirAll(dest, 0755); err != nil {
				return fmt.Errorf("create restored directory %s: %w", header.Name, err)
			}
			continue
		}
		if header.Size < 0 || header.Size > 1<<30 {
			return fmt.Errorf("invalid file size for %q", header.Name)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return fmt.Errorf("create restore parent for %s: %w", header.Name, err)
		}
		if err := ensureNoSymlinkParents(root, filepath.Dir(dest)); err != nil {
			return err
		}
		if info, err := os.Lstat(dest); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", dest)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect restore destination: %w", err)
		}
		temp, err := os.CreateTemp(filepath.Dir(dest), ".tutela-restore-*")
		if err != nil {
			return fmt.Errorf("create temporary restore file: %w", err)
		}
		_, copyErr := io.CopyN(temp, tr, header.Size)
		closeErr := temp.Close()
		if copyErr != nil {
			os.Remove(temp.Name())
			return fmt.Errorf("write restored file %s: %w", header.Name, copyErr)
		}
		if closeErr != nil {
			os.Remove(temp.Name())
			return fmt.Errorf("close restored file %s: %w", header.Name, closeErr)
		}
		if err := os.Chmod(temp.Name(), os.FileMode(header.Mode)&0777); err != nil {
			os.Remove(temp.Name())
			return fmt.Errorf("set restored file permissions %s: %w", header.Name, err)
		}
		if err := os.Rename(temp.Name(), dest); err != nil {
			os.Remove(temp.Name())
			return fmt.Errorf("install restored file %s: %w", header.Name, err)
		}
	}
}

func ensureNoSymlinkParents(root, parent string) error {
	rel, err := filepath.Rel(root, parent)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("restore path escapes project directory")
	}
	current := root
	if info, err := os.Lstat(current); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("project directory must not be a symlink during restore")
	}
	if rel == "." {
		return nil
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect restore path: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to restore through symlink %s", current)
		}
	}
	return nil
}
