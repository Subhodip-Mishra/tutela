package snapshot

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/subhodip/tutela/internal/config"
)

func TestCheckpointEncryptsEnvironmentAndRestoresFiles(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "checkpoints")
	envPath := filepath.Join(project, ".env")
	codePath := filepath.Join(project, "main.go")
	if err := os.WriteFile(envPath, []byte("API_TOKEN=private-value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codePath, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}

	manager := Manager{Root: state}
	cp, artifacts, err := manager.Create(context.Background(), project, "test", config.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 2 || artifacts[1].Kind != "environment" {
		t.Fatalf("expected project and environment artifacts, got %#v", artifacts)
	}
	environment, err := os.ReadFile(artifacts[1].Path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(environment, []byte("private-value")) {
		t.Fatal("encrypted environment artifact contains plaintext secret")
	}
	if err := assertTarHasNoPath(filepath.Join(state, cp.ID, "project.tar.gz"), ".env"); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(codePath, []byte("after\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("API_TOKEN=changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "created-later.txt"), []byte("kept"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.Restore(context.Background(), cp, artifacts, project, config.Defaults()); err != nil {
		t.Fatal(err)
	}
	code, _ := os.ReadFile(codePath)
	env, _ := os.ReadFile(envPath)
	if string(code) != "before\n" {
		t.Fatalf("code was not restored: %q", code)
	}
	if string(env) != "API_TOKEN=private-value\n" {
		t.Fatalf("environment was not restored: %q", env)
	}
	if _, err := os.Stat(filepath.Join(project, "created-later.txt")); err != nil {
		t.Fatalf("overlay restore unexpectedly removed a later file: %v", err)
	}
}

func TestExtractTarRejectsTraversal(t *testing.T) {
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	if err := writer.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0600, Size: 1, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if err := extractTar(bytes.NewReader(archive.Bytes()), target); err == nil {
		t.Fatal("expected traversal path to be rejected")
	}
}

func TestArchiveStreamsEntriesInDeterministicOrder(t *testing.T) {
	project := t.TempDir()
	for path, contents := range map[string]string{
		"z.txt":     "z",
		"a.txt":     "a",
		"sub/b.txt": "b",
		"sub/c.txt": "c",
	} {
		fullPath := filepath.Join(project, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	archivePath := filepath.Join(t.TempDir(), "project.tar.gz")
	if _, err := archiveProject(context.Background(), project, archivePath, config.Defaults()); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	var got []string
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, header.Name)
	}
	want := []string{"a.txt", "sub/", "sub/b.txt", "sub/c.txt", "z.txt"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("archive entries = %v, want %v", got, want)
	}
}

func TestCheckpointCaptureFailureLeavesNoTemporaryDirectory(t *testing.T) {
	project := t.TempDir()
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("KEY=value\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "state", "checkpoints")
	cfg := config.Defaults()
	cfg.PostgresURL = "invalid-postgres-url"
	if _, _, err := (Manager{Root: root}).Create(context.Background(), project, "failure", cfg); err == nil {
		t.Fatal("invalid PostgreSQL URL should fail checkpoint creation")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed capture left temporary checkpoint data: %v", entries)
	}
}

func assertTarHasNoPath(path, forbidden string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gz.Close()
	reader := tar.NewReader(gz)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if strings.Contains(header.Name, forbidden) {
			return fmt.Errorf("archive contains forbidden path %q", header.Name)
		}
	}
}
