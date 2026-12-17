package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/subhodip/tutela/internal/alerts"
	"github.com/subhodip/tutela/internal/policy"
	"github.com/subhodip/tutela/internal/store"
)

func TestPolicyCLICommandsAndNonBlockingWebhookInHook(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")

	run := func(stdin string, args ...string) (string, error) {
		t.Helper()
		root, err := newRoot()
		if err != nil {
			return "", err
		}
		root.SetArgs(append([]string{"--project", project, "--state-dir", state}, args...))
		root.SetIn(strings.NewReader(stdin))
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		err = root.Execute()
		return out.String(), err
	}

	// 1. `tutela policy init`
	initOut, err := run("", "policy", "init")
	if err != nil {
		t.Fatalf("policy init failed: %v (%s)", err, initOut)
	}
	// `tutela policy check` fails until an agent hook is installed.
	if _, err := run("", "policy", "check"); err == nil || !strings.Contains(err.Error(), "no active Tutela agent hooks") {
		t.Fatalf("expected policy check to require active hook, got: %v", err)
	}
	if _, err := run("", "hook", "install", "claude"); err != nil {
		t.Fatal(err)
	}
	checkOut, err := run("", "policy", "check")
	if err != nil {
		t.Fatalf("policy check failed after hook install: %v (%s)", err, checkOut)
	}
	if !strings.Contains(checkOut, "[OK] Policy syntax valid") || !strings.Contains(checkOut, "[OK] claude hook active") {
		t.Fatalf("unexpected policy check output:\n%s", checkOut)
	}

	// 2. `tutela policy sync` over HTTPS with SHA-256 lock + tamper check
	slowRelease := make(chan struct{})
	slowWebhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-slowRelease:
		}
	}))
	defer slowWebhook.Close()
	defer close(slowRelease)

	remotePolicy := []byte("version: 1\nenvironment: prod\nblocked_commands:\n  - \"curl * | sh\"\nprotected_files:\n  - \".env*\"\n  - \"*.pem\"\nsql_guard:\n  block_destructive_in_prod: true\n  checkpoint_before: [DROP, TRUNCATE, ALTER, DELETE]\nalerts:\n  webhook_url: \"" + slowWebhook.URL + "\"\n  format: slack\n  notify_on: [blocked_secret, prod_guard, self_protect]\n")
	expectedHash := policy.SHA256Hex(remotePolicy)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(remotePolicy)
	}))
	defer tlsSrv.Close()

	prevClient := policyHTTPClient
	policyHTTPClient = tlsSrv.Client()
	t.Cleanup(func() { policyHTTPClient = prevClient })

	if _, err := run("", "policy", "sync", tlsSrv.URL, "--sha256", expectedHash); err != nil {
		t.Fatalf("policy sync failed: %v", err)
	}
	if _, err := run("", "policy", "check"); err != nil {
		t.Fatalf("policy check after sync failed: %v", err)
	}

	// 3. Hook blocked by prod_guard with a 5s hanging webhook MUST NOT block CLI execution.
	payload, _ := json.Marshal(map[string]any{"cwd": project, "tool_name": "Bash", "command": "rm -rf ./data"})
	start := time.Now()
	hookOut, err := run(string(payload), "hook", "claude")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hook claude failed: %v", err)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("hook claude blocked on slow webhook (%v)", elapsed)
	}
	if !strings.Contains(hookOut, "deny") {
		t.Fatalf("expected prod denial from hook: %s", hookOut)
	}
	alerts.WaitPending(3 * time.Second)
}

func TestCLIExportAndImportWithMockPostgres(t *testing.T) {
	srcProject := filepath.Join(t.TempDir(), "src")
	srcState := filepath.Join(t.TempDir(), "src-state")
	if err := os.MkdirAll(srcProject, 0700); err != nil {
		t.Fatal(err)
	}
	const cfgYAML = "version: 1\nenvironment: local\npostgres_url: postgres://user:pass@127.0.0.1:5432/tutela_test\ninteractive_prompt: false\n"
	if err := os.WriteFile(filepath.Join(srcProject, ".tutela.yml"), []byte(cfgYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcProject, "app.go"), []byte("package main // repro\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcProject, ".env"), []byte("DB_PASS=very_secret_db_pw\n"), 0600); err != nil {
		t.Fatal(err)
	}

	toolDir := t.TempDir()
	ext := ".exe"
	if runtime.GOOS != "windows" {
		ext = ""
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"pg_dump", "pg_restore", "psql"} {
		if err := copyFile(exe, filepath.Join(toolDir, tool+ext), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", toolDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	dbState := filepath.Join(t.TempDir(), "mock-postgres.state")
	t.Setenv("TUTELA_MOCK_POSTGRES_STATE", dbState)
	if err := os.WriteFile(dbState, []byte("clean\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cp := createTestCheckpoint(t, srcProject, srcState)

	shareFile := filepath.Join(t.TempDir(), "repro.tutela")
	exportRoot, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	exportRoot.SetArgs([]string{"--project", srcProject, "--state-dir", srcState, "export", cp.ID, "--out", shareFile, "--sanitize"})
	var expOut bytes.Buffer
	exportRoot.SetOut(&expOut)
	exportRoot.SetErr(&expOut)
	if err := exportRoot.Execute(); err != nil {
		t.Fatalf("tutela export failed: %v (%s)", err, expOut.String())
	}

	// Teammate project imports shareFile.
	dstProject := filepath.Join(t.TempDir(), "teammate")
	dstState := filepath.Join(t.TempDir(), "dst-state")
	if err := os.MkdirAll(dstProject, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstProject, ".tutela.yml"), []byte(cfgYAML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstProject, "app.go"), []byte("package main // before-import\n"), 0600); err != nil {
		t.Fatal(err)
	}

	importRoot, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	importRoot.SetArgs([]string{"--project", dstProject, "--state-dir", dstState, "import", shareFile, "--yes"})
	var impOut bytes.Buffer
	importRoot.SetOut(&impOut)
	importRoot.SetErr(&impOut)
	if err := importRoot.Execute(); err != nil {
		t.Fatalf("tutela import failed: %v (%s)", err, impOut.String())
	}

	gotApp, _ := os.ReadFile(filepath.Join(dstProject, "app.go"))
	if string(gotApp) != "package main // repro\n" {
		t.Fatalf("imported app.go = %q", gotApp)
	}
	gotExample, _ := os.ReadFile(filepath.Join(dstProject, ".env.example"))
	if strings.Contains(string(gotExample), "very_secret_db_pw") || !strings.Contains(string(gotExample), "DB_PASS=") {
		t.Fatalf("unexpected imported .env.example: %q", gotExample)
	}
	gotDB, _ := os.ReadFile(dbState)
	if !strings.Contains(string(gotDB), "users table exists") {
		t.Fatalf("DB was not restored by import: %q", gotDB)
	}
	db, err := store.Open(filepath.Join(dstState, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	cps, err := db.ListCheckpoints(t.Context(), dstProject)
	_ = db.Close()
	if err != nil || len(cps) != 1 {
		t.Fatalf("expected 1 pre-import safety checkpoint, got %d (%v)", len(cps), err)
	}
}
