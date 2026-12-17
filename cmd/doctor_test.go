package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/policy"
	"github.com/subhodip/tutela/internal/ui"
)

func TestVersionSubcommandOutputsMetadata(t *testing.T) {
	root, err := newRoot()
	if err != nil {
		t.Fatal(err)
	}
	root.SetArgs([]string{"version"})
	var out bytes.Buffer
	root.SetOut(&out)
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"tutela " + ui.Version, "commit: " + ui.Commit, "built:  " + ui.BuildDate, "go:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("version output missing %q:\n%s", want, text)
		}
	}
}

func TestDoctorChecksFlightRecorderPolicyHooksAndTools(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "state")

	run := func(args ...string) (string, error) {
		t.Helper()
		root, err := newRoot()
		if err != nil {
			return "", err
		}
		root.SetArgs(append([]string{"--project", project, "--state-dir", state}, args...))
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		err = root.Execute()
		return out.String(), err
	}

	if _, err := run("init", "--yes"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("policy", "init"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("checkpoint"); err != nil {
		t.Fatal(err)
	}

	out, err := run("doctor")
	if err != nil {
		t.Fatalf("doctor failed on healthy project: %v\n%s", err, out)
	}
	for _, expected := range []string{
		"[OK] Tutela binary:",
		"[OK] SQLite state database:",
		"[OK] Git for Shadow-Git:",
		"[OK] project initialization:",
		"[OK] claude hook:",
		"[OK] Flight Recorder log:",
		"[OK] team policy:",
	} {
		if !strings.Contains(out, expected) {
			t.Fatalf("doctor output missing %q:\n%s", expected, out)
		}
	}

	// Tamper with Flight Recorder log and verify doctor catches it.
	logPath, err := flight.LogPath(state, project)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "checkpointed", "allowed", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	out, err = run("doctor")
	if err == nil || !strings.Contains(out, "[FAIL] Flight Recorder log:") {
		t.Fatalf("doctor failed to flag tampered Flight Recorder log: err=%v\n%s", err, out)
	}

	// Restore valid policy check via invalid YAML failure test.
	if err := os.WriteFile(filepath.Join(project, policy.FileName), []byte("version: 99\nenvironment: bad\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err = run("doctor")
	if err == nil || !strings.Contains(out, "[FAIL] team policy:") {
		t.Fatalf("doctor failed to flag invalid team policy: err=%v\n%s", err, out)
	}
}
