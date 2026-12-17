package cmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/subhodip/tutela/internal/store"
)

func TestDisasterRecoveryRestoresWipedProjectAndEnv(t *testing.T) {
	project := filepath.Join(t.TempDir(), "workspace")
	state := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(filepath.Join(project, "src"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, data := range map[string]string{
		".tutela.yml": "version: 1\nenvironment: local\n",
		".env":        "TOKEN=restore-me\n",
		"src/main.go": "package main\nfunc main() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(project, path), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cp := createTestCheckpoint(t, project, state)
	makeWritableForRemoval(t, project)
	if err := os.RemoveAll(project); err != nil {
		t.Fatal(err)
	}
	if err := runUndoForTest(t, project, state, cp.ID); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{".env": "TOKEN=restore-me\n", "src/main.go": "package main\nfunc main() {}\n"} {
		got, err := os.ReadFile(filepath.Join(project, path))
		if err != nil {
			t.Fatalf("restore %s: %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("restored %s = %q, want %q", path, got, want)
		}
	}
}

func TestPostgresDropTableRestoredByUndoWithLocalMockHarness(t *testing.T) {
	project := filepath.Join(t.TempDir(), "workspace")
	state := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte("version: 1\nenvironment: local\npostgres_url: postgres://user:pass@127.0.0.1:5432/tutela_test\ninteractive_prompt: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	toolDir := t.TempDir()
	ext := ".exe"
	mode := os.FileMode(0700)
	if runtime.GOOS != "windows" {
		ext = ""
		mode = 0700
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"pg_dump", "pg_restore", "psql"} {
		if err := copyFile(exe, filepath.Join(toolDir, tool+ext), mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", toolDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	dbState := filepath.Join(t.TempDir(), "mock-postgres.state")
	t.Setenv("TUTELA_MOCK_POSTGRES_STATE", dbState)
	if err := os.WriteFile(dbState, []byte("users table exists\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cp := createTestCheckpoint(t, project, state)
	if err := os.WriteFile(dbState, []byte("DROP TABLE users\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runUndoForTest(t, project, state, cp.ID); err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(dbState)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restored), "users table exists") || !strings.Contains(string(restored), "rogue_table absent") {
		t.Fatalf("mock pg_restore did not restore dropped table: %q", restored)
	}
}

func TestPostgresDroppedTableRestoredWhenTestURLIsSet(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_URL is unset; local mock harness covers pg_dump/pg_restore flow")
	}
	for _, tool := range []string{"pg_dump", "pg_restore", "psql"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("TEST_POSTGRES_URL is set but required tool %q is unavailable: %v", tool, err)
		}
	}
	project := filepath.Join(t.TempDir(), "workspace")
	state := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte("version: 1\nenvironment: local\npostgres_url: ${TEST_POSTGRES_URL}\ninteractive_prompt: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = psqlExec(t, dsn, "DROP TABLE IF EXISTS public.users, public.rogue_table;") })
	if err := psqlExec(t, dsn, "DROP TABLE IF EXISTS public.users, public.rogue_table; CREATE TABLE public.users (id integer primary key); INSERT INTO public.users VALUES (7);"); err != nil {
		t.Fatal(err)
	}
	cp := createTestCheckpoint(t, project, state)
	if err := psqlExec(t, dsn, "DROP TABLE public.users; CREATE TABLE public.rogue_table (id integer primary key);"); err != nil {
		t.Fatal(err)
	}
	if err := runUndoForTest(t, project, state, cp.ID); err != nil {
		t.Fatal(err)
	}
	out, err := psqlQuery(t, dsn, "SELECT count(*) FROM public.users WHERE id=7;")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) != "1" {
		t.Fatalf("users table row was not restored, query returned %q", out)
	}
	rogue, err := psqlQuery(t, dsn, "SELECT to_regclass('public.rogue_table') IS NULL;")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(rogue) != "t" {
		t.Fatalf("post-snapshot rogue_table remains after undo: %q", rogue)
	}
}

func TestMain(m *testing.M) {
	if secret := os.Getenv("TUTELA_TEST_EMIT_SECRET"); secret != "" {
		b64 := base64.StdEncoding.EncodeToString([]byte(secret))
		escaped := url.QueryEscape(secret)
		lowerEscaped := strings.ReplaceAll(escaped, "%2F", "%2f")
		lowerEscaped = strings.ReplaceAll(lowerEscaped, "%2B", "%2b")
		_, _ = os.Stdout.WriteString("raw=" + secret[:5])
		_, _ = os.Stdout.WriteString(secret[5:] + " b64=" + b64[:6])
		_, _ = os.Stdout.WriteString(b64[6:] + "\n")
		_, _ = os.Stderr.WriteString("url=" + escaped + " lower=" + lowerEscaped + "\n")
		os.Exit(0)
	}
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
	if base == "pg_dump" {
		_, _ = os.Stdout.Write([]byte("MOCK-DUMP:users table exists\n"))
		os.Exit(0)
	}
	if base == "pg_restore" {
		if len(os.Args) == 0 {
			os.Exit(2)
		}
		source := os.Args[len(os.Args)-1]
		data, err := os.ReadFile(source)
		if err != nil || !bytes.Contains(data, []byte("MOCK-DUMP:users table exists")) {
			os.Exit(3)
		}
		var output string
		for _, arg := range os.Args {
			if strings.HasPrefix(arg, "--file=") {
				output = strings.TrimPrefix(arg, "--file=")
				break
			}
		}
		if output == "" {
			os.Exit(5)
		}
		hasAtomic := false
		for _, arg := range os.Args {
			if arg == "--single-transaction" {
				hasAtomic = true
			}
		}
		if !hasAtomic {
			os.Exit(8)
		}
		if err := os.WriteFile(output, []byte("BEGIN;\nCREATE TABLE public.users (id integer);\nCOMMIT;\n"), 0600); err != nil {
			os.Exit(6)
		}
		os.Exit(0)
	}
	if base == "psql" {
		var scriptPath string
		for _, arg := range os.Args {
			if strings.HasPrefix(arg, "--file=") {
				scriptPath = strings.TrimPrefix(arg, "--file=")
				break
			}
		}
		script, err := os.ReadFile(scriptPath)
		if err != nil || !bytes.Contains(script, []byte("DROP SCHEMA IF EXISTS public CASCADE")) || !bytes.Contains(script, []byte("CREATE TABLE public.users")) {
			os.Exit(7)
		}
		if err := os.WriteFile(os.Getenv("TUTELA_MOCK_POSTGRES_STATE"), []byte("users table exists\nrogue_table absent\n"), 0600); err != nil {
			os.Exit(4)
		}
		os.Exit(0)
	}
	launchConfirmationPopup = func(string, string, string, bool) (bool, error) { return false, nil }
	os.Exit(m.Run())
}

func TestNodeScriptDeletesSrcAndUndoRestoresIt(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is unavailable")
	}
	project := filepath.Join(t.TempDir(), "workspace")
	state := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(filepath.Join(project, "src", "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	for path, body := range map[string]string{
		".tutela.yml":         "version: 1\nenvironment: local\n",
		"src/main.js":         "console.log('main')\n",
		"src/nested/data.txt": "restore this\n",
		"cleanup.js":          "require('node:fs').rmSync('src', { recursive: true, force: true })\n",
	} {
		if err := os.WriteFile(filepath.Join(project, path), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "hook", "claude"})
	root.SetIn(bytes.NewBufferString(`{"cwd":"` + filepath.ToSlash(project) + `","tool_name":"Bash","command":"node cleanup.js"}`))
	var hookOut bytes.Buffer
	root.SetOut(&hookOut)
	root.SetErr(&hookOut)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if hookOut.Len() != 0 {
		t.Fatalf("script-runner pre-hook was not silent: %q", hookOut.String())
	}
	db, err := store.Open(filepath.Join(state, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	checkpoints, err := db.ListCheckpoints(t.Context(), project)
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 1 {
		t.Fatalf("node script hook created %d checkpoints, want one", len(checkpoints))
	}
	if _, err := os.Stat(filepath.Join(project, "src")); err != nil {
		t.Fatalf("source unexpectedly missing before script: %v", err)
	}
	cleanup := exec.Command("node", "cleanup.js")
	cleanup.Dir = project
	if output, err := cleanup.CombinedOutput(); err != nil {
		t.Fatalf("run cleanup.js: %v: %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(project, "src")); !os.IsNotExist(err) {
		t.Fatalf("cleanup script did not remove src/: %v", err)
	}
	if err := runUndoForTest(t, project, state, checkpoints[0].ID); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"src/main.js": "console.log('main')\n", "src/nested/data.txt": "restore this\n"} {
		got, err := os.ReadFile(filepath.Join(project, path))
		if err != nil {
			t.Fatalf("restored %s: %v", path, err)
		}
		if string(got) != want {
			t.Fatalf("restored %s = %q, want %q", path, got, want)
		}
	}
}

func createTestCheckpoint(t *testing.T, project, state string) (cp struct{ ID string }) {
	t.Helper()
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "checkpoint"})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(state, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	items, err := db.ListCheckpoints(context.Background(), project)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) == 0 {
		t.Fatal("checkpoint was not recorded")
	}
	return struct{ ID string }{ID: items[0].ID}
}

func runUndoForTest(t *testing.T, project, state, id string) error {
	t.Helper()
	root, err := newRoot()
	if err != nil {
		return err
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "undo", "--yes", id})
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	return root.Execute()
}

func makeWritableForRemoval(t *testing.T, root string) {
	t.Helper()
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			_ = os.Chmod(path, 0600)
		}
		return nil
	})
}

func copyFile(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, mode)
}

func psqlExec(t *testing.T, dsn, sql string) error {
	t.Helper()
	cmd := exec.Command("psql", dsn, "-v", "ON_ERROR_STOP=1", "-c", sql)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("psql: %w: %s", err, output)
	}
	return nil
}
func psqlQuery(t *testing.T, dsn, sql string) (string, error) {
	t.Helper()
	cmd := exec.Command("psql", dsn, "-At", "-v", "ON_ERROR_STOP=1", "-c", sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("psql: %w: %s", err, out)
	}
	return string(out), nil
}
