package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEndToEndRecoveryAndSelfProtectionProof(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	sourcePath := filepath.Join(project, "src", "index.js")
	envPath := filepath.Join(project, ".env")
	if err := os.MkdirAll(filepath.Dir(sourcePath), 0700); err != nil {
		t.Fatal(err)
	}
	const source = "console.log('original project');\n"
	const secret = "API_KEY=supersecret123\n"
	if err := os.WriteFile(sourcePath, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) string {
		t.Helper()
		root, err := newRoot()
		if err != nil {
			t.Fatal(err)
		}
		root.SetArgs(append([]string{"--project", project, "--state-dir", state}, args...))
		root.SetIn(strings.NewReader(""))
		var output bytes.Buffer
		root.SetOut(&output)
		root.SetErr(&output)
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}

	run("init")
	fields := strings.Fields(run("checkpoint", "--label", "proof"))
	if len(fields) < 2 {
		t.Fatalf("unexpected checkpoint output: %q", fields)
	}
	checkpointID := fields[1]
	envArtifact := filepath.Join(state, "checkpoints", checkpointID, "environment.enc")
	encrypted, err := os.ReadFile(envArtifact)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, []byte("supersecret123")) {
		t.Fatal("stored environment artifact contains the plaintext API key")
	}
	if !bytes.HasPrefix(encrypted, []byte("SGENV001")) {
		t.Fatal("stored environment artifact is missing the authenticated-encryption format marker")
	}

	if err := os.Remove(sourcePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, []byte("API_KEY=corrupted\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("undo", "--yes", checkpointID)

	restoredSource, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredSource) != source {
		t.Fatalf("source was not fully restored: %q", restoredSource)
	}
	restoredEnv, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredEnv) != secret {
		t.Fatalf("environment was not decrypted and restored: %q", restoredEnv)
	}

	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--project", project, "--state-dir", state, "hook", "claude"})
	input, err := json.Marshal(map[string]string{"cwd": project, "tool_name": "Bash", "command": "rm -rf ~/.tutela"})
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
		t.Fatalf("hook returned invalid denial JSON: %s (%v)", output.String(), err)
	}
	if response.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("Tutela state deletion was not denied: %s", output.String())
	}
}
