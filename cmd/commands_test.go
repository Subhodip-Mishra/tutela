package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/subhodip/tutela/internal/ui"
)

func TestCLIInitCheckpointStatusAndUndo(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")
	source := filepath.Join(project, "main.txt")
	envFile := filepath.Join(project, ".env")
	if err := os.WriteFile(source, []byte("before\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envFile, []byte("TOKEN=before-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) string {
		t.Helper()
		root, err := newRoot()
		if err != nil {
			t.Fatal(err)
		}
		args = append([]string{"--project", project, "--state-dir", state}, args...)
		root.SetArgs(args)
		var output bytes.Buffer
		root.SetOut(&output)
		root.SetErr(&output)
		root.SetIn(strings.NewReader(""))
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}

	run("init")
	checkpointOutput := run("checkpoint", "--label", "test")
	fields := strings.Fields(checkpointOutput)
	if len(fields) < 2 {
		t.Fatalf("unexpected checkpoint output: %q", checkpointOutput)
	}
	checkpointID := fields[1]
	shortID := checkpointID[:7]
	if got := run("diff", "#"+shortID); !strings.Contains(got, "No file differences") {
		t.Fatalf("diff did not resolve short ID: %s", got)
	}
	run("pin", shortID)
	run("unpin", "#"+shortID)
	if err := os.WriteFile(source, []byte("after\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envFile, []byte("TOKEN=after-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}

	status := run("status")
	if !strings.Contains(status, "▄██████▄") {
		t.Fatal("status screen did not render the Tutela mascot")
	}
	run("undo", "--yes", "1")
	restored, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != "before\n" {
		t.Fatalf("unexpected restored source: %q", restored)
	}
	restoredEnv, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredEnv) != "TOKEN=before-secret\n" {
		t.Fatalf("unexpected restored environment: %q", restoredEnv)
	}
}

func TestVersionFlagUsesSharedReleaseVersion(t *testing.T) {
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"--version"})
	var output bytes.Buffer
	root.SetOut(&output)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.TrimSpace(output.String()), "tutela version "+ui.Version; got != want {
		t.Fatalf("--version = %q, want %q", got, want)
	}
}

func TestInitSkipsHooksWithoutTTYAndHonorsFlags(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	runInit := func(project string, args ...string) string {
		t.Helper()
		root, err := newRoot()
		if err != nil {
			t.Fatal(err)
		}
		args = append([]string{"--project", project, "--state-dir", filepath.Join(t.TempDir(), "state"), "init"}, args...)
		root.SetArgs(args)
		var output bytes.Buffer
		root.SetOut(&output)
		root.SetErr(&output)
		root.SetIn(strings.NewReader(""))
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		return output.String()
	}

	project := t.TempDir()
	runInit(project)
	if _, err := os.Stat(filepath.Join(project, ".claude", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("non-interactive init unexpectedly installed a hook (stat err: %v)", err)
	}

	project = t.TempDir()
	if out := runInit(project, "--yes"); !strings.Contains(out, "[OK] Claude Code hook installed.") {
		t.Fatalf("--yes did not install the default Claude hook: %s", out)
	}
	if _, err := os.Stat(filepath.Join(project, ".claude", "settings.json")); err != nil {
		t.Fatalf("Claude hook config not written: %v", err)
	}

	project = t.TempDir()
	runInit(project, "--yes", "--no-hooks")
	if _, err := os.Stat(filepath.Join(project, ".claude", "settings.json")); !os.IsNotExist(err) {
		t.Fatalf("--no-hooks did not take precedence (stat err: %v)", err)
	}
}

func TestInitDefaultYesPromptChoices(t *testing.T) {
	for _, test := range []struct {
		input string
		want  bool
	}{{"\n", true}, {"y\n", true}, {"Y\n", true}, {"n\n", false}, {"N\n", false}} {
		var output bytes.Buffer
		got, err := confirmDefaultYes(strings.NewReader(test.input), &output, "Install AI agent guard hook for Claude Code? [Y/n] ")
		if err != nil {
			t.Fatal(err)
		}
		if got != test.want {
			t.Errorf("choice %q = %t, want %t", test.input, got, test.want)
		}
	}
}
