package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadResolvesSecretEnvironmentReferences(t *testing.T) {
	project := t.TempDir()
	t.Setenv("TUTELA_TEST_DATABASE_URL", "postgres://safe@example.test/db")
	content := []byte("version: 1\nenvironment: local\npostgres_url: ${TUTELA_TEST_DATABASE_URL}\n")
	if err := os.WriteFile(filepath.Join(project, FileName), content, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PostgresURL != "postgres://safe@example.test/db" {
		t.Fatalf("unexpected expanded DSN %q", cfg.PostgresURL)
	}
}

func TestLoadRejectsUnsetSecretReference(t *testing.T) {
	project := t.TempDir()
	t.Setenv("TUTELA_UNSET_DATABASE_URL", "")
	if err := os.WriteFile(filepath.Join(project, FileName), []byte("version: 1\npostgres_url: env:TUTELA_UNSET_DATABASE_URL\n"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, err := Load(project); err == nil {
		t.Fatal("expected an unset environment variable to be reported")
	}
}

func TestDefaultsIncludeCheckpointRetention(t *testing.T) {
	if got := Defaults().MaxCheckpoints; got != 50 {
		t.Fatalf("default max_checkpoints = %d, want 50", got)
	}
	if !Defaults().Snow || !Defaults().InteractivePrompt {
		t.Fatal("snow and interactive_prompt should be enabled by default")
	}
}

func TestSnowDefaultsEnabledAndCanBeDisabled(t *testing.T) {
	project := t.TempDir()
	cfg, err := Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Snow {
		t.Fatal("snow should default to enabled")
	}
	if err := os.WriteFile(filepath.Join(project, FileName), []byte("version: 1\nsnow: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Snow {
		t.Fatal("snow: false was ignored")
	}
}

func TestSnapshotTimeoutDefaultsAndValidation(t *testing.T) {
	project := t.TempDir()
	cfg, err := Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SnapshotTimeoutSeconds != 30 {
		t.Fatalf("default snapshot timeout = %d, want 30", cfg.SnapshotTimeoutSeconds)
	}
	if err := os.WriteFile(filepath.Join(project, FileName), []byte("version: 1\nsnapshot_timeout_seconds: 12\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(project)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SnapshotTimeoutSeconds != 12 {
		t.Fatalf("configured snapshot timeout = %d, want 12", cfg.SnapshotTimeoutSeconds)
	}
	if err := os.WriteFile(filepath.Join(project, FileName), []byte("version: 1\nsnapshot_timeout_seconds: -1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(project); err == nil {
		t.Fatal("negative snapshot timeout should be rejected")
	}
}
