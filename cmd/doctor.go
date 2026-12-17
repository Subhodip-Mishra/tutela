package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/internal/snapshot"
	"github.com/subhodip/tutela/internal/ui"
)

func newDoctorCommand(opts *options) *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "Check Tutela storage, project, Git, and agent hooks", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		project, err := projectPath(opts)
		if err != nil {
			return err
		}
		failures := 0
		report := func(name string, err error, note string) {
			status := "OK"
			detail := note
			if err != nil {
				status, detail, failures = "FAIL", err.Error(), failures+1
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[%s] %s: %s\n", status, name, detail)
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), ui.Header(project))
		db, dbErr := openStore(opts)
		if dbErr == nil {
			dbErr = db.Health(cmd.Context())
			if db != nil {
				_ = db.Close()
			}
		}
		report("SQLite state database", dbErr, "integrity check passed")
		state, stateErr := stateRoot(opts)
		if stateErr == nil {
			keyStatus, keyErr := snapshot.CheckEnvironmentKey(state)
			if errors.Is(keyErr, os.ErrNotExist) {
				report("environment encryption key", nil, "not created yet; it will be created when an environment file is checkpointed")
			} else {
				report("environment encryption key", keyErr, keyStatus)
			}
		} else {
			report("environment encryption key", stateErr, "")
		}
		_, gitErr := exec.LookPath("git")
		report("Git for Shadow-Git", gitErr, "available")
		cfgPath := filepath.Join(project, config.FileName)
		if _, statErr := os.Stat(cfgPath); errors.Is(statErr, os.ErrNotExist) {
			_, legacyErr := os.Stat(filepath.Join(project, ".safeguard.yml"))
			if legacyErr == nil {
				report("project initialization", nil, "legacy .safeguard.yml detected; run tutela init to create .tutela.yml")
			} else {
				report("project initialization", errors.New(".tutela.yml is missing; run tutela init"), "")
			}
		} else {
			report("project initialization", statErr, "initialized")
		}
		for _, agent := range []string{"claude", "cursor", "codex"} {
			path := filepath.Join(project, filepath.FromSlash(hookConfigPaths[agent]))
			installed, hookErr := agentHookInstalled(path, agent)
			if hookErr != nil {
				report(agent+" hook", hookErr, "")
			} else if !installed {
				report(agent+" hook", fmt.Errorf("not installed in %s", path), "")
			} else {
				report(agent+" hook", nil, "installed")
			}
		}
		if failures > 0 {
			return fmt.Errorf("doctor found %d issue(s)", failures)
		}
		return nil
	}}
}
