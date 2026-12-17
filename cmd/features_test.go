package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiffAndCleanRestore(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	for path, content := range map[string]string{
		filepath.Join(project, "src", "app.js"): "before\n",
		filepath.Join(project, "remove.txt"):    "old\n",
		filepath.Join(project, ".env"):          "API_KEY=old\n",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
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
	fields := strings.Fields(run("checkpoint"))
	checkpointID := fields[1]
	if err := os.WriteFile(filepath.Join(project, "src", "app.js"), []byte("after\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(project, "remove.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("API_KEY=new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "created.txt"), []byte("later\n"), 0600); err != nil {
		t.Fatal(err)
	}
	diff := run("diff", checkpointID)
	for _, expected := range []string{"modified\t.env", "modified\tsrc/app.js", "deleted\tremove.txt", "added\tcreated.txt"} {
		if !strings.Contains(diff, expected) {
			t.Errorf("diff output missing %q:\n%s", expected, diff)
		}
	}
	run("undo", "--clean", "--yes", checkpointID)
	if _, err := os.Stat(filepath.Join(project, "created.txt")); !os.IsNotExist(err) {
		t.Fatalf("clean restore retained post-checkpoint file: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(project, "src", "app.js")); err != nil || string(data) != "before\n" {
		t.Fatalf("source not restored: %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(project, ".env")); err != nil || string(data) != "API_KEY=old\n" {
		t.Fatalf("environment not restored: %q, %v", data, err)
	}
}

func TestHookInstallerMergesAndUninstallsOnlyTutelaEntry(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	configPath := filepath.Join(project, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}

	original := `{"custom":"keep","hooks":{"PreToolUse":[{"matcher":"Write","hooks":[{"type":"command","command":"other-hook"}]},{"matcher":"Bash","hooks":[{"type":"command","command":"safeguard hook claude"}]}],"PostToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"safeguard hook post claude"}]}]}}`
	if err := os.WriteFile(configPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		t.Helper()
		root, err := newRoot()
		if err != nil {
			t.Fatal(err)
		}
		root.SetArgs(append([]string{"--project", project, "--state-dir", state}, args...))
		var output bytes.Buffer
		root.SetOut(&output)
		root.SetErr(&output)
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}
	run("hook", "install", "claude")
	var merged map[string]any
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &merged); err != nil {
		t.Fatal(err)
	}
	if merged["custom"] != "keep" {
		t.Fatalf("installer overwrote unrelated setting: %#v", merged)
	}
	serialized, _ := json.Marshal(merged["hooks"])
	if !bytes.Contains(serialized, []byte("other-hook")) || !bytes.Contains(serialized, []byte("tutela hook claude")) || !bytes.Contains(serialized, []byte("tutela hook post claude")) || bytes.Contains(serialized, []byte("safeguard hook")) {
		t.Fatalf("installer did not preserve existing hooks and add Tutela: %s", serialized)
	}
	if output := run("hook", "status", "claude"); !strings.Contains(output, "installed") {
		t.Fatalf("unexpected hook status: %s", output)
	}
	run("hook", "uninstall", "claude")
	data, err = os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("tutela hook claude")) || bytes.Contains(data, []byte("tutela hook post claude")) || bytes.Contains(data, []byte("safeguard hook")) || !bytes.Contains(data, []byte("other-hook")) {
		t.Fatalf("uninstall did not remove only Tutela's entry: %s", data)
	}
}

func TestRestorePreservesTargetWithRetentionLimitOne(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	config := "version: 1\nenvironment: local\nmax_checkpoints: 1\n"
	if err := os.WriteFile(filepath.Join(project, ".tutela.yml"), []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(project, "source.txt")
	if err := os.WriteFile(source, []byte("checkpoint\n"), 0600); err != nil {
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
	checkpointID := strings.Fields(run("checkpoint"))[1]
	if err := os.WriteFile(source, []byte("changed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run("undo", "--yes", checkpointID)
	if data, err := os.ReadFile(source); err != nil || string(data) != "checkpoint\n" {
		t.Fatalf("restore failed under retention pruning: %q, %v", data, err)
	}
}
