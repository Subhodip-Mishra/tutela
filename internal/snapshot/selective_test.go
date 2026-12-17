package snapshot

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/subhodip/tutela/internal/config"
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
