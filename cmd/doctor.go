package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/policy"
	"github.com/subhodip/tutela/internal/snapshot"
	"github.com/subhodip/tutela/internal/ui"
)

func newDoctorCommand(opts *options) *cobra.Command {
	return &cobra.Command{Use: "doctor", Short: "Check Tutela binary, storage, keyring, Git, Postgres tools, hooks, Flight Recorder, and policy", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		project, err := projectPath(opts)
		if err != nil {
			return err
		}
		failures := 0
		warnings := 0
		out := cmd.OutOrStdout()
		report := func(name string, err error, note string) {
			status := "OK"
			detail := note
			if err != nil {
				status, detail, failures = "FAIL", err.Error(), failures+1
			}
			_, _ = fmt.Fprintf(out, "[%s] %s: %s\n", status, name, detail)
		}
		warn := func(name, note string) {
			warnings++
			_, _ = fmt.Fprintf(out, "[WARN] %s: %s\n", name, note)
		}

		_, _ = fmt.Fprintln(out, ui.Header(project))
		report("Tutela binary", nil, fmt.Sprintf("%s (commit %s, built %s, %s %s/%s)",
			ui.Version, ui.Commit, ui.BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH))

		db, dbErr := openStore(opts)
		if dbErr == nil {
			dbErr = db.Health(cmd.Context())
			if db != nil {
				_ = db.Close()
			}
		}
		report("SQLite state database", dbErr, "integrity check passed")

		if krErr := snapshot.CheckKeyringAvailability(); krErr != nil {
			warn("OS keyring", fmt.Sprintf("unavailable (%v); 0600 fallback file will be used", krErr))
		} else {
			report("OS keyring", nil, "available")
		}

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

		cfg, cfgLoadErr := projectConfig(project)
		_, pgDumpErr := exec.LookPath("pg_dump")
		_, pgRestoreErr := exec.LookPath("pg_restore")
		if pgDumpErr == nil && pgRestoreErr == nil {
			report("PostgreSQL tools", nil, "pg_dump and pg_restore available")
		} else {
			missing := make([]string, 0, 2)
			if pgDumpErr != nil {
				missing = append(missing, "pg_dump")
			}
			if pgRestoreErr != nil {
				missing = append(missing, "pg_restore")
			}
			if cfgLoadErr == nil && cfg.PostgresURL != "" {
				report("PostgreSQL tools", fmt.Errorf("%s not found on PATH (required by postgres_url)", strings.Join(missing, ", ")), "")
			} else {
				warn("PostgreSQL tools", fmt.Sprintf("%s not found on PATH (optional unless postgres_url is configured)", strings.Join(missing, ", ")))
			}
		}

		cfgPath := filepath.Join(project, config.FileName)
		if _, statErr := os.Stat(cfgPath); errors.Is(statErr, os.ErrNotExist) {
			_, legacyErr := os.Stat(filepath.Join(project, ".safeguard.yml"))
			if legacyErr == nil {
				warn("project initialization", "legacy .safeguard.yml detected; run tutela init to create .tutela.yml")
			} else {
				report("project initialization", errors.New(".tutela.yml is missing; run tutela init"), "")
			}
		} else {
			report("project initialization", statErr, "initialized")
		}

		installedHooks := 0
		for _, agent := range []string{"claude", "cursor", "codex"} {
			path := filepath.Join(project, filepath.FromSlash(hookConfigPaths[agent]))
			installed, hookErr := agentHookInstalled(path, agent)
			if hookErr != nil {
				report(agent+" hook", hookErr, "")
			} else if !installed {
				warn(agent+" hook", fmt.Sprintf("not installed (%s)", path))
			} else {
				installedHooks++
				report(agent+" hook", nil, "installed")
			}
		}
		if installedHooks == 0 {
			warn("agent guardrails", "no active agent hooks installed; run tutela hook install claude|cursor|codex")
		}

		if stateErr == nil {
			logPath, logErr := flight.LogPath(state, project)
			if logErr != nil {
				report("Flight Recorder log", logErr, "")
			} else {
				res, verifyErr := flight.Verify(logPath)
				if verifyErr != nil {
					report("Flight Recorder log", verifyErr, "")
				} else {
					report("Flight Recorder log", nil, fmt.Sprintf("verified %d entries intact", res.Entries))
				}
			}
		}

		polPath := filepath.Join(project, policy.FileName)
		polBytes, polReadErr := os.ReadFile(polPath)
		if errors.Is(polReadErr, os.ErrNotExist) {
			warn("team policy", ".tutela-policy.yaml not present (optional; run tutela policy init)")
		} else if polReadErr != nil {
			report("team policy", polReadErr, "")
		} else if pol, parseErr := policy.ParseAndValidate(polBytes, true); parseErr != nil {
			report("team policy", parseErr, "")
		} else if lockRec, hasLock, lockErr := policy.ReadLock(project); lockErr != nil {
			report("team policy", lockErr, "")
		} else if hasLock && !strings.EqualFold(policy.SHA256Hex(polBytes), lockRec.SHA256) {
			report("team policy", fmt.Errorf(".tutela-policy.yaml SHA-256 does not match %s", policy.LockFileName), "")
		} else {
			report("team policy", nil, fmt.Sprintf("valid (environment=%s)", pol.Environment))
		}

		if failures > 0 {
			return fmt.Errorf("doctor found %d issue(s) (%d warning(s))", failures, warnings)
		}
		return nil
	}}
}
