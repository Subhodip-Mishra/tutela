package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/subhodip/tutela/internal/store"
)

func TestCursorHookCheckpointsBeforeDestructiveShell(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte("version: 1\ninteractive_prompt: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "main.go"), []byte("package main\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "hook", "cursor"})
	input, err := json.Marshal(map[string]any{"cwd": project, "command": "rm -rf ./generated"})
	if err != nil {
		t.Fatal(err)
	}
	root.SetIn(bytes.NewReader(input))
	var output bytes.Buffer
	root.SetOut(&output)
	root.SetErr(&output)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	var response map[string]any
	if err := json.Unmarshal(output.Bytes(), &response); err != nil {
		t.Fatalf("hook did not return valid Cursor JSON: %s (%v)", output.String(), err)
	}
	if response["permission"] != "ask" {
		t.Fatalf("expected a permission prompt after checkpoint, got %v", response)
	}
	db, err := store.Open(filepath.Join(state, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkpoints, err := db.ListCheckpoints(t.Context(), project)
	if err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 1 {
		t.Fatalf("expected exactly one pre-command checkpoint, got %d", len(checkpoints))
	}
}

func TestClaudeHookDeniesProductionCommand(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte("version: 1\nenvironment: prod\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "hook", "claude"})
	input, err := json.Marshal(map[string]any{
		"cwd": project, "tool_name": "Bash",
		"tool_input": map[string]string{"command": "rm -rf ./data"},
	})
	if err != nil {
		t.Fatal(err)
	}
	root.SetIn(bytes.NewReader(input))
	var output bytes.Buffer
	root.SetOut(&output)
	root.SetErr(&output)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	var response struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
			Reason             string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(output.Bytes(), &response); err != nil {
		t.Fatalf("hook did not return a Claude denial: %s (%v)", output.String(), err)
	}
	if response.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("expected production command denial, got %s", output.String())
	}
}

func TestHookBlocksRawEnvironmentReads(t *testing.T) {
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--state-dir", filepath.Join(t.TempDir(), "state"), "hook", "claude"})
	root.SetIn(bytes.NewBufferString(`{"cwd":".","tool_name":"Bash","command":"cat .env"}`))
	var output bytes.Buffer
	root.SetOut(&output)
	root.SetErr(&output)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatalf("invalid hook response: %s", output.String())
	}
	encoded, _ := json.Marshal(result)
	if !bytes.Contains(encoded, []byte("Secret Leak Firewall: reading .env is blocked by Tutela")) {
		t.Fatalf("secret read was not denied clearly: %s", encoded)
	}
}

func TestHookBlocksFirewallBypassesAndFreshInstall(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")

	// Verify fresh hook installation actually writes hook entries.
	installCmd, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	installCmd.SetArgs([]string{"--project", project, "--state-dir", state, "hook", "install", "claude"})
	var installOut bytes.Buffer
	installCmd.SetOut(&installOut)
	installCmd.SetErr(&installOut)
	if err := installCmd.Execute(); err != nil {
		t.Fatal(err)
	}
	settingsData, err := os.ReadFile(filepath.Join(project, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(settingsData, []byte("tutela hook claude")) || !bytes.Contains(settingsData, []byte("tutela hook post claude")) {
		t.Fatalf("fresh claude hook install wrote empty/incomplete config: %s", settingsData)
	}

	bypasses := []struct {
		agent   string
		payload map[string]any
	}{
		{"claude", map[string]any{"cwd": project, "tool_name": "Bash", "command": `head -n 5 "./.env.local"`}},
		{"cursor", map[string]any{"cwd": project, "command": `python -c "print(open('.env').read())"`}},
		{"codex", map[string]any{"cwd": project, "tool_name": "Bash", "command": `export -p`}},
		{"claude", map[string]any{"cwd": project, "tool_name": "PowerShell", "command": `Get-ChildItem Env:`}},
	}
	for _, tc := range bypasses {
		root, err := newRoot()
		if err != nil {
			t.Fatal(err)
		}
		root.SetArgs([]string{"--project", project, "--state-dir", state, "hook", tc.agent})
		raw, err := json.Marshal(tc.payload)
		if err != nil {
			t.Fatal(err)
		}
		root.SetIn(bytes.NewReader(raw))
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(out.Bytes(), []byte("Secret Leak Firewall")) {
			t.Fatalf("hook %s failed to block bypass %v: %s", tc.agent, tc.payload, out.String())
		}
	}
}

func TestWrapRedactsRawBase64AndURLEncodedSecrets(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	const secret = "s3cr3t/val+123"
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("API_SECRET="+secret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Build a tiny helper Go command or use `go run`? Even faster: use the test binary itself via env var!
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TUTELA_TEST_EMIT_SECRET", secret)

	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "wrap", "--", exe})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	output := out.String()
	for _, leaked := range []string{
		secret,
		"czNjcjN0L3ZhbCsxMjM=",
		"s3cr3t%2Fval%2B123",
		"s3cr3t%2fval%2b123",
	} {
		if bytes.Contains([]byte(output), []byte(leaked)) {
			t.Fatalf("tutela wrap leaked %q in output:\n%s", leaked, output)
		}
	}
	if !bytes.Contains([]byte(output), []byte("***REDACTED_BY_TUTELA***")) {
		t.Fatalf("expected redaction marker in wrap output:\n%s", output)
	}
}
