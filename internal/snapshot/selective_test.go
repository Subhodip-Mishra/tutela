package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/pkg/models"
)

func TestSelectiveRestoreIsolationAndDryRun(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "checkpoints")
	codePath := filepath.Join(project, "app.go")
	envPath := filepath.Join(project, ".env")
	if err := os.WriteFile(codePath, []byte("package main // v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("API_KEY=v1_secret\nKEEP_ME=one\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := Manager{Root: state}
	cfg := config.Defaults()
	cp, artifacts, err := mgr.Create(context.Background(), project, "base", cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Mutate both code and .env, plus create an untracked file.
	if err := os.WriteFile(codePath, []byte("package main // v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("API_KEY=v2_secret\nNEW_VAR=extra\n"), 0600); err != nil {
		t.Fatal(err)
	}
	laterPath := filepath.Join(project, "later.txt")
	if err := os.WriteFile(laterPath, []byte("untracked\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Dry-run check: reports exact diffs and never leaks .env secret values or modifies disk.
	report, err := mgr.DryRun(context.Background(), cp, artifacts, project, cfg, ScopeAll, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.CodeModified) != 1 || report.CodeModified[0] != "app.go" || report.CodeRetained != 1 {
		t.Fatalf("unexpected DryRun code report: %+v", report)
	}
	if len(report.EnvChanges) != 3 {
		t.Fatalf("expected 3 env key changes (API_KEY modified, KEEP_ME added, NEW_VAR removed), got %+v", report.EnvChanges)
	}

	// --only=code --clean: restores code and deletes later.txt, but MUST preserve .env!
	if err := mgr.RestoreScope(context.Background(), cp, artifacts, project, cfg, ScopeCode, true); err != nil {
		t.Fatal(err)
	}
	gotCode, _ := os.ReadFile(codePath)
	gotEnv, _ := os.ReadFile(envPath)
	if string(gotCode) != "package main // v1\n" {
		t.Fatalf("code not restored: %q", gotCode)
	}
	if string(gotEnv) != "API_KEY=v2_secret\nNEW_VAR=extra\n" {
		t.Fatalf("--only=code unexpectedly modified .env: %q", gotEnv)
	}
	if _, err := os.Stat(laterPath); !os.IsNotExist(err) {
		t.Fatalf("--only=code --clean did not remove untracked code file: %v", err)
	}

	// Mutate code again, then run --only=env: restores .env while leaving code untouched!
	if err := os.WriteFile(codePath, []byte("package main // uncommitted-v3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RestoreScope(context.Background(), cp, artifacts, project, cfg, ScopeEnv, false); err != nil {
		t.Fatal(err)
	}
	gotCode, _ = os.ReadFile(codePath)
	gotEnv, _ = os.ReadFile(envPath)
	if string(gotCode) != "package main // uncommitted-v3\n" {
		t.Fatalf("--only=env modified workspace code: %q", gotCode)
	}
	if string(gotEnv) != "API_KEY=v1_secret\nKEEP_ME=one\n" {
		t.Fatalf("--only=env did not restore .env: %q", gotEnv)
	}

	// --only=db on checkpoint without DB snapshot must fail cleanly.
	if err := mgr.RestoreScope(context.Background(), cp, artifacts, project, cfg, ScopeDB, false); err == nil || !strings.Contains(err.Error(), "PostgreSQL") {
		t.Fatalf("expected clear missing DB error, got: %v", err)
	}
}

func TestParsePGRestoreListTables(t *testing.T) {
	toc := []byte(`
; Archive created
123; 1259 16385 TABLE public users postgres
124; 1259 16390 TABLE app orders postgres
125; 0 0 TABLE DATA public users postgres
`)
	tables := parsePGRestoreListTables(toc)
	if strings.Join(tables, ",") != "app.orders,public.users" {
		t.Fatalf("unexpected tables: %v", tables)
	}
}

func TestSelectiveScopeWithRedisAndDockerArtifacts(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "checkpoints")
	if err := os.WriteFile(filepath.Join(project, "app.go"), []byte("package main // v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mgr := Manager{Root: state}
	cfg := config.Defaults()
	cfg.RedisAddress = "127.0.0.1:6379"
	cfg.DockerVolumes = []string{"pg-data"}
	cp, artifacts, err := mgr.Create(context.Background(), project, "with-redis-docker", config.Defaults())
	if err != nil {
		t.Fatal(err)
	}

	// Attach synthetic redis-rdb and docker-volume artifacts inside checkpoint dir.
	redisPath := filepath.Join(state, cp.ID, "redis.rdb")
	if err := os.WriteFile(redisPath, []byte("REDIS0011"), 0600); err != nil {
		t.Fatal(err)
	}
	rSum := sha256.Sum256([]byte("REDIS0011"))
	volPath := filepath.Join(state, cp.ID, "docker-volume.tar")
	if err := os.WriteFile(volPath, []byte("tar"), 0600); err != nil {
		t.Fatal(err)
	}
	vSum := sha256.Sum256([]byte("tar"))
	artifacts = append(artifacts,
		models.SnapshotArtifact{CheckpointID: cp.ID, Kind: "redis-rdb", Path: redisPath, SHA256: hex.EncodeToString(rSum[:])},
		models.SnapshotArtifact{CheckpointID: cp.ID, Kind: "docker-volume:" + base64.RawURLEncoding.EncodeToString([]byte("pg-data")), Path: volPath, SHA256: hex.EncodeToString(vSum[:])},
	)

	// --only=code succeeds even when redis-rdb is present, and never touches DB/Redis/Docker.
	if err := os.WriteFile(filepath.Join(project, "app.go"), []byte("package main // v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RestoreScope(context.Background(), cp, artifacts, project, cfg, ScopeCode, false); err != nil {
		t.Fatalf("--only=code failed with redis/docker artifacts present: %v", err)
	}
	got, _ := os.ReadFile(filepath.Join(project, "app.go"))
	if string(got) != "package main // v1\n" {
		t.Fatalf("code not restored: %q", got)
	}

	// --only=db preserves existing Redis manual-restore refusal.
	if err := mgr.RestoreScope(context.Background(), cp, artifacts, project, cfg, ScopeDB, false); err == nil || !strings.Contains(err.Error(), "Redis RDB") {
		t.Fatalf("expected Redis manual-restore refusal on --only=db, got: %v", err)
	}

	// --dry-run --only=db lists both redis-rdb and docker-volume cleanly.
	report, err := mgr.DryRun(context.Background(), cp, artifacts, project, cfg, ScopeDB, false)
	if err != nil {
		t.Fatalf("DryRun --only=db failed: %v", err)
	}
	if len(report.DBTargets) != 2 {
		t.Fatalf("expected 2 DBTargets (redis-rdb + docker-volume), got %+v", report.DBTargets)
	}
}
