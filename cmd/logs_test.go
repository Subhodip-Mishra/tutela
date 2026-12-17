package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/proxy"
)

func TestFlightRecorderCapturesHooksWrapCheckpointUndoAndCLILogs(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	const envSecret = "flight_secret_value_12345"
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte("version: 1\ninteractive_prompt: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("API_SECRET="+envSecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "app.txt"), []byte("v1\n"), 0600); err != nil {
		t.Fatal(err)
	}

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

	// 1. Checkpoint
	cpOut, err := run("", "checkpoint", "--label", "flight-test")
	if err != nil {
		t.Fatalf("checkpoint failed: %v", err)
	}
	cpID := strings.Fields(cpOut)[1]

	// 2. Claude hook blocked by Secret Firewall (with raw secret in command text too)
	hookIn, _ := json.Marshal(map[string]any{
		"cwd":       project,
		"tool_name": "Bash",
		"command":   "cat .env # " + envSecret,
	})
	if _, err := run(string(hookIn), "hook", "claude"); err != nil {
		t.Fatalf("hook claude failed: %v", err)
	}

	// 3. Wrap command emitting secret (ActionRedacted)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TUTELA_TEST_EMIT_SECRET", envSecret)
	if _, err := run("", "wrap", "--", exe); err != nil {
		t.Fatalf("wrap failed: %v", err)
	}
	t.Setenv("TUTELA_TEST_EMIT_SECRET", "")

	// 4. Undo
	if _, err := run("", "undo", "--yes", cpID); err != nil {
		t.Fatalf("undo failed: %v", err)
	}

	// Verify chain via CLI: `tutela logs --verify`
	verifyOut, err := run("", "logs", "--verify")
	if err != nil {
		t.Fatalf("logs --verify failed: %v (%s)", err, verifyOut)
	}
	if !strings.Contains(verifyOut, "4 entries intact") {
		t.Fatalf("unexpected verify output: %s", verifyOut)
	}

	// Filter via CLI: `--blocked --risk high|critical --agent claude-code --since 24h`
	tableOut, err := run("", "logs", "--blocked", "--risk", "high|critical", "--agent", "claude-code", "--since", "24h", "--limit", "10")
	if err != nil {
		t.Fatalf("logs filtered failed: %v", err)
	}
	if !strings.Contains(tableOut, "[CRITICAL]") || !strings.Contains(tableOut, "blocked") || !strings.Contains(tableOut, "claude-code") {
		t.Fatalf("unexpected filtered table output:\n%s", tableOut)
	}
	if strings.Contains(tableOut, envSecret) {
		t.Fatalf("logs output leaked raw secret:\n%s", tableOut)
	}

	// Export JSON & CSV
	jsonOutPath := filepath.Join(t.TempDir(), "audit.json")
	if _, err := run("", "logs", "--export", "json", "--out", jsonOutPath); err != nil {
		t.Fatalf("logs --export json failed: %v", err)
	}
	jsonBytes, err := os.ReadFile(jsonOutPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jsonBytes), envSecret) {
		t.Fatalf("exported JSON leaked secret: %s", jsonBytes)
	}
	var exported []flight.Entry
	if err := json.Unmarshal(jsonBytes, &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported) != 4 || exported[2].Action != flight.ActionRedacted {
		t.Fatalf("unexpected exported entries: %+v", exported)
	}

	csvOutPath := filepath.Join(t.TempDir(), "audit.csv")
	if _, err := run("", "logs", "--export", "csv", "--out", csvOutPath); err != nil {
		t.Fatalf("logs --export csv failed: %v", err)
	}
	csvFile, err := os.Open(csvOutPath)
	if err != nil {
		t.Fatal(err)
	}
	csvRows, err := csv.NewReader(csvFile).ReadAll()
	_ = csvFile.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(csvRows) != 5 {
		t.Fatalf("expected header + 4 CSV rows, got %d", len(csvRows))
	}

	// Tamper with log file and ensure `tutela logs --verify` exits non-zero pointing to line/seq
	logPath, err := flight.LogPath(state, project)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	lines[1] = strings.Replace(lines[1], `"blocked"`, `"allowed"`, 1)
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := run("", "logs", "--verify"); err == nil || !strings.Contains(err.Error(), "line 2 (seq 2)") {
		t.Fatalf("expected verify failure at line 2 (seq 2), got: %v", err)
	}
}

func TestProxyFlightRecorderCapture(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")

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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan struct{})
	done := make(chan error, 1)
	recorded := make(chan struct{}, 2)

	srv := proxy.Server{
		ListenAddr: proxyAddr,
		TargetAddr: backendLn.Addr().String(),
		BeforeWithID: func(context.Context) (string, error) {
			return "cp-proxy-1", nil
		},
		OnQuery: func(ev proxy.QueryEvent) {
			action := flight.ActionAllowed
			risk := flight.RiskLow
			if ev.Destructive {
				action = flight.ActionCheckpointed
				risk = sqlRiskLevel(ev.Query)
			}
			if _, err := flight.Append(state, flight.EventInput{
				Project:        project,
				AgentSource:    flight.AgentProxy,
				CommandOrQuery: ev.Query,
				RiskLevel:      risk,
				Action:         action,
				CheckpointID:   ev.CheckpointID,
				DurationMS:     ev.Duration.Milliseconds(),
			}); err != nil {
				t.Errorf("flight.Append from proxy: %v", err)
			}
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
	startup := []byte{0, 0, 0, 8, 0, 3, 0, 0}
	if _, err := conn.Write(startup); err != nil {
		t.Fatal(err)
	}
	sendQuery := func(q string) {
		payload := append([]byte(q), 0)
		msg := make([]byte, 5+len(payload))
		msg[0] = 'Q'
		binary.BigEndian.PutUint32(msg[1:5], uint32(4+len(payload)))
		copy(msg[5:], payload)
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
	}
	sendQuery("SELECT 1")
	sendQuery("DROP TABLE users")
	for i := 0; i < 2; i++ {
		<-recorded
	}
	_ = conn.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("proxy ListenAndServe: %v", err)
	}

	logPath, err := flight.LogPath(state, project)
	if err != nil {
		t.Fatal(err)
	}
	res, err := flight.Verify(logPath)
	if err != nil || !res.Intact || res.Entries != 2 {
		t.Fatalf("Verify proxy flight log = (%+v, %v)", res, err)
	}
	entries, err := flight.Read(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if entries[0].Action != flight.ActionAllowed || entries[1].Action != flight.ActionCheckpointed || entries[1].RiskLevel != flight.RiskCritical || entries[1].CheckpointID != "cp-proxy-1" {
		t.Fatalf("unexpected proxy flight entries: %+v", entries)
	}
}
