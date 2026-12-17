package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/interceptor"
	"github.com/subhodip/tutela/internal/proxy"
	"github.com/subhodip/tutela/internal/store"
)

func TestSelectiveUndoOnlyDBNeverModifiesWorkspaceOrEnv(t *testing.T) {
	project := filepath.Join(t.TempDir(), "workspace")
	state := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(project, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte("version: 1\nenvironment: local\npostgres_url: postgres://user:pass@127.0.0.1:5432/tutela_test\ninteractive_prompt: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	codePath := filepath.Join(project, "main.go")
	envPath := filepath.Join(project, ".env")
	if err := os.WriteFile(codePath, []byte("package main // cp1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("API_SECRET=cp1_secret_val\n"), 0600); err != nil {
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
	if err := os.WriteFile(dbState, []byte("users table exists\n"), 0600); err != nil {
		t.Fatal(err)
	}

	cp := createTestCheckpoint(t, project, state)

	// Mutate code, .env, and DB after checkpoint.
	if err := os.WriteFile(codePath, []byte("package main // uncommitted-work\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("API_SECRET=current_secret_val\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbState, []byte("DROP TABLE users\n"), 0600); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) string {
		t.Helper()
		root, err := newRoot()
		if err != nil {
			t.Fatal(err)
		}
		root.SetArgs(append([]string{"--project", project, "--state-dir", state}, args...))
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		if err := root.Execute(); err != nil {
			t.Fatalf("tutela %v failed: %v\n%s", args, err, out.String())
		}
		return out.String()
	}

	// 1. Dry-run must NOT modify code, .env, DB, or create safety checkpoints.
	dryOut := run("undo", "--dry-run", cp.ID)
	if !strings.Contains(dryOut, "main.go") || !strings.Contains(dryOut, "API_SECRET") || !strings.Contains(dryOut, "public.users") {
		t.Fatalf("dry-run missing expected summaries:\n%s", dryOut)
	}
	if strings.Contains(dryOut, "cp1_secret_val") || strings.Contains(dryOut, "current_secret_val") {
		t.Fatalf("dry-run leaked secret value:\n%s", dryOut)
	}
	if gotDB, _ := os.ReadFile(dbState); string(gotDB) != "DROP TABLE users\n" {
		t.Fatalf("dry-run modified DB state: %q", gotDB)
	}

	// 2. --only=db restores DB while preserving uncommitted code and .env, and captures a safety checkpoint.
	run("undo", "--only=db", "--yes", cp.ID)
	if gotDB, _ := os.ReadFile(dbState); !strings.Contains(string(gotDB), "users table exists") {
		t.Fatalf("--only=db did not restore DB: %q", gotDB)
	}
	if gotCode, _ := os.ReadFile(codePath); string(gotCode) != "package main // uncommitted-work\n" {
		t.Fatalf("--only=db modified workspace code: %q", gotCode)
	}
	if gotEnv, _ := os.ReadFile(envPath); string(gotEnv) != "API_SECRET=current_secret_val\n" {
		t.Fatalf("--only=db modified .env: %q", gotEnv)
	}

	db, err := store.Open(filepath.Join(state, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	cps, err := db.ListCheckpoints(t.Context(), project)
	_ = db.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 2 {
		t.Fatalf("expected 2 checkpoints (original + pre-restore safety), got %d", len(cps))
	}

	// 3. --only=env restores .env while preserving uncommitted code.
	run("undo", "--only=env", "--yes", cp.ID)
	if gotCode, _ := os.ReadFile(codePath); string(gotCode) != "package main // uncommitted-work\n" {
		t.Fatalf("--only=env modified workspace code: %q", gotCode)
	}
	if gotEnv, _ := os.ReadFile(envPath); string(gotEnv) != "API_SECRET=cp1_secret_val\n" {
		t.Fatalf("--only=env did not restore .env: %q", gotEnv)
	}
}

func TestBlastRadiusBannerAndFlightMetadataInHookAndProxy(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte("version: 1\ninteractive_prompt: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(project, "trash"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "trash", "a.txt"), []byte("a"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "trash", "b.txt"), []byte("b"), 0600); err != nil {
		t.Fatal(err)
	}

	// Hook blast-radius warning on stderr + Flight Recorder metadata.
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "hook", "claude"})
	payload, _ := json.Marshal(map[string]any{"cwd": project, "tool_name": "Bash", "command": "rm -rf ./trash"})
	root.SetIn(bytes.NewReader(payload))
	var hookOut, hookErr bytes.Buffer
	root.SetOut(&hookOut)
	root.SetErr(&hookErr)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hookErr.String(), "Blast radius: rm affects 2 file(s)") || !strings.Contains(hookErr.String(), "Checkpoint ") {
		t.Fatalf("expected blast-radius banner on hook stderr, got:\n%s", hookErr.String())
	}

	// Proxy blast-radius warning + Flight Recorder metadata.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := proxyLn.Addr().String()
	_ = proxyLn.Close()

	var proxyErr bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	recorded := make(chan struct{}, 1)
	srv := proxy.Server{
		ListenAddr: proxyAddr,
		TargetAddr: backendLn.Addr().String(),
		BeforeQuery: func(_ context.Context, query string) (string, error) {
			blast := interceptor.AnalyzeSQLBlastRadius(query)
			if blast != nil {
				proxyErr.WriteString("Blast radius: " + blast.Summary + " · Checkpoint cp-sql-1 saved\n")
			}
			return "cp-sql-1", nil
		},
		OnQuery: func(ev proxy.QueryEvent) {
			blast := interceptor.AnalyzeSQLBlastRadius(ev.Query)
			_, _ = flight.Append(state, flight.EventInput{
				Project:        project,
				AgentSource:    flight.AgentProxy,
				CommandOrQuery: ev.Query,
				RiskLevel:      sqlRiskLevel(ev.Query),
				Action:         flight.ActionCheckpointed,
				CheckpointID:   ev.CheckpointID,
				DurationMS:     ev.Duration.Milliseconds(),
				BlastRadius:    toFlightBlastRadius(blast),
			})
			recorded <- struct{}{}
		},
		OnListening: func() error {
			close(ready)
			return nil
		},
	}
	go func() { done <- srv.ListenAndServe(ctx) }()
	<-ready

	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte{0, 0, 0, 8, 0, 3, 0, 0})
	q := "DELETE FROM sessions"
	p := append([]byte(q), 0)
	msg := make([]byte, 5+len(p))
	msg[0] = 'Q'
	binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(p)))
	copy(msg[5:], p)
	_, _ = conn.Write(msg)
	<-recorded
	_ = conn.Close()
	cancel()
	<-done

	if !strings.Contains(proxyErr.String(), "DELETE (no WHERE) on [sessions]") {
		t.Fatalf("expected SQL blast radius banner, got: %s", proxyErr.String())
	}

	logPath, err := flight.LogPath(state, project)
	if err != nil {
		t.Fatal(err)
	}
	res, err := flight.Verify(logPath)
	if err != nil || !res.Intact || res.Entries != 2 {
		t.Fatalf("Verify flight log with blast radius failed: (%+v, %v)", res, err)
	}
	entries, err := flight.Read(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if entries[0].BlastRadius == nil || entries[0].BlastRadius.EstimatedFiles != 2 {
		t.Fatalf("hook blast radius not persisted: %+v", entries[0])
	}
	if entries[1].BlastRadius == nil || entries[1].BlastRadius.Operation != "DELETE (no WHERE)" {
		t.Fatalf("proxy blast radius not persisted: %+v", entries[1])
	}
}
