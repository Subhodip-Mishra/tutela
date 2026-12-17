package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/alerts"
	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/interceptor"
	"github.com/subhodip/tutela/internal/policy"
	"github.com/subhodip/tutela/internal/proxy"
	"github.com/subhodip/tutela/internal/snapshot"
	"github.com/subhodip/tutela/internal/ui"
	"github.com/subhodip/tutela/pkg/models"
)

func newInitCommand(opts *options) *cobra.Command {
	var yes, noHooks bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize Tutela configuration in the project",
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			if err := config.WriteDefault(project); err != nil {
				return err
			}
			db, err := openStore(opts)
			if err != nil {
				return err
			}
			defer db.Close()
			if err := db.Audit(cmd.Context(), "project.init", "cli", project); err != nil {
				return err
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Initialized Tutela in %s\n", project); err != nil {
				return err
			}
			if noHooks {
				return nil
			}
			agents := detectProjectAgents(project)
			if yes {
				return installSuggestedHooks(cmd, opts, project, agents)
			}
			if !ui.IsInteractiveTerminal(os.Stdin, os.Stdout) {
				return nil
			}
			prompt := "Install AI agent guard hook for " + agentDisplayName(agents[0]) + "? [Y/n] "
			if len(agents) > 1 {
				var names []string
				for _, agent := range agents {
					names = append(names, agentDisplayName(agent))
				}
				prompt = "Install guard hooks for " + strings.Join(names, ", ") + "? [Y/n] "
			}
			accepted, err := confirmDefaultYes(cmd.InOrStdin(), cmd.OutOrStdout(), prompt)
			if err != nil || !accepted {
				return err
			}
			return installSuggestedHooks(cmd, opts, project, agents)
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "install detected agent hooks without prompting")
	cmd.Flags().BoolVar(&noHooks, "no-hooks", false, "skip agent hook installation")
	return cmd
}

func confirmDefaultYes(in io.Reader, out io.Writer, prompt string) (bool, error) {
	if _, err := fmt.Fprint(out, prompt); err != nil {
		return false, err
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read hook installation choice: %w", err)
	}
	if errors.Is(err, io.EOF) && line == "" {
		return false, nil
	}
	answer := strings.TrimSpace(line)
	return answer == "" || strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes"), nil
}

func detectProjectAgents(project string) []string {
	agents := make([]string, 0, 3)
	folders := map[string]string{"claude": ".claude", "cursor": ".cursor", "codex": ".codex"}
	for _, agent := range []string{"claude", "cursor", "codex"} {
		_, projectErr := os.Stat(filepath.Join(project, folders[agent]))
		_, systemErr := exec.LookPath(agent)
		if projectErr == nil || systemErr == nil {
			agents = append(agents, agent)
		}
	}
	if len(agents) == 0 {
		return []string{"claude"}
	}
	return agents
}

func agentDisplayName(agent string) string {
	switch agent {
	case "claude":
		return "Claude Code"
	case "cursor":
		return "Cursor"
	case "codex":
		return "Codex"
	default:
		return agent
	}
}

func installSuggestedHooks(cmd *cobra.Command, opts *options, project string, agents []string) error {
	for _, agent := range agents {
		if err := installHook(cmd, opts, project, agent); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "[OK] %s hook installed.\n", agentDisplayName(agent)); err != nil {
			return err
		}
	}
	return nil
}

func installHook(cmd *cobra.Command, opts *options, project, agent string) error {
	hookCommand := newHookManagementCommand(&options{project: project, stateDir: opts.stateDir}, "install")
	hookCommand.SetArgs([]string{agent})
	hookCommand.SetIn(cmd.InOrStdin())
	hookCommand.SetOut(io.Discard)
	hookCommand.SetErr(io.Discard)
	return hookCommand.Execute()
}

func newCheckpointCommand(opts *options) *cobra.Command {
	var label string
	cmd := &cobra.Command{
		Use:   "checkpoint",
		Short: "Capture a code and encrypted environment checkpoint",
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			if strings.TrimSpace(label) == "" {
				label = "manual"
			}
			start := time.Now()
			cp, err := createCheckpoint(cmd.Context(), opts, project, label)
			if err != nil {
				return err
			}
			recordFlightEvent(opts, flight.EventInput{
				Project:        project,
				AgentSource:    flight.AgentManual,
				CommandOrQuery: "tutela checkpoint --label " + label,
				RiskLevel:      flight.RiskLow,
				Action:         flight.ActionCheckpointed,
				CheckpointID:   cp.ID,
				DurationMS:     time.Since(start).Milliseconds(),
			})
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Checkpoint %s created (%s)\n", cp.ID, cp.Label)
			return err
		},
	}
	cmd.Flags().StringVarP(&label, "label", "l", "manual", "checkpoint label")
	return cmd
}

func newTimelineCommand(opts *options) *cobra.Command {
	var plain, dryRun bool
	cmd := &cobra.Command{
		Use:   "timeline",
		Short: "Browse project checkpoints",
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			db, err := openStore(opts)
			if err != nil {
				return err
			}
			defer db.Close()
			checkpoints, err := db.ListCheckpoints(cmd.Context(), project)
			if err != nil {
				return err
			}
			cfg, err := projectConfig(project)
			if err != nil {
				return err
			}
			if !plain {
				entries := make([]ui.TimelineEntry, 0, len(checkpoints))
				for _, cp := range checkpoints {
					_, artifacts, err := db.GetCheckpoint(cmd.Context(), cp.ID, project)
					if err != nil {
						return err
					}
					entries = append(entries, ui.TimelineEntry{Checkpoint: cp, Artifacts: artifacts})
				}
				state, err := stateRoot(opts)
				if err != nil {
					return err
				}
				manager := snapshot.Manager{Root: filepath.Join(state, "checkpoints")}
				previewFn := func(cp models.Checkpoint, scope string) (string, error) {
					_, artifacts, err := db.GetCheckpoint(cmd.Context(), cp.ID, project)
					if err != nil {
						return "", err
					}
					report, err := manager.DryRun(cmd.Context(), cp, artifacts, project, cfg, scope, false)
					if err != nil {
						return "", err
					}
					return ui.RenderDryRunReport(report, ui.SnowAllowed()), nil
				}
				sel, ok, err := ui.TimelineWithScope(entries, cfg.Snow, project, previewFn)
				if err != nil || !ok {
					return err
				}
				return restoreCheckpointWithOptions(cmd, opts, project, sel.Checkpoint, true, false, sel.Scope, dryRun)
			}
			for _, cp := range checkpoints {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\n",
					cp.CreatedAt.Local().Format(time.RFC3339), cp.ID, cp.Label, cp.Project); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&plain, "plain", false, "print a script-friendly list instead of opening the TUI")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "preview changes without restoring files or databases")
	return cmd
}

func newUndoCommand(opts *options) *cobra.Command {
	var yes, clean, dryRun bool
	var only string
	cmd := &cobra.Command{
		Use:   "undo CHECKPOINT_ID",
		Short: "Restore project files and encrypted environment from a checkpoint",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			scope, err := snapshot.ParseRestoreScope(only)
			if err != nil {
				return err
			}
			project, err := filepath.Abs(opts.project)
			if err != nil {
				return fmt.Errorf("resolve project directory: %w", err)
			}
			if info, statErr := os.Stat(project); errors.Is(statErr, os.ErrNotExist) {
				if dryRun {
					return fmt.Errorf("project directory %s does not exist for dry-run", project)
				}
				if err := os.MkdirAll(project, 0700); err != nil {
					return fmt.Errorf("recreate project directory for restore: %w", err)
				}
			} else if statErr != nil {
				return fmt.Errorf("inspect project directory: %w", statErr)
			} else if !info.IsDir() {
				return fmt.Errorf("project path %s is not a directory", project)
			}
			db, err := openStore(opts)
			if err != nil {
				return err
			}
			defer db.Close()
			cp, err := db.ResolveCheckpoint(cmd.Context(), project, args[0])
			if err != nil {
				return err
			}
			return restoreCheckpointWithOptions(cmd, opts, project, cp, yes, clean, scope, dryRun)
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip interactive confirmation")
	cmd.Flags().BoolVar(&clean, "clean", false, "also remove untracked files created after the checkpoint")
	cmd.Flags().StringVar(&only, "only", "all", "selective restore scope: code, db, env, or all")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "preview affected files, .env keys, and DB tables without applying changes")
	return cmd
}

func restoreCheckpoint(cmd *cobra.Command, opts *options, project string, cp models.Checkpoint, yes, clean bool) error {
	return restoreCheckpointWithOptions(cmd, opts, project, cp, yes, clean, snapshot.ScopeAll, false)
}

func restoreCheckpointWithOptions(cmd *cobra.Command, opts *options, project string, cp models.Checkpoint, yes, clean bool, only string, dryRun bool) error {
	scope, err := snapshot.ParseRestoreScope(only)
	if err != nil {
		return err
	}
	start := time.Now()
	undoCmd := "tutela undo " + cp.ID
	if scope != snapshot.ScopeAll {
		undoCmd += " --only=" + scope
	}
	if clean {
		undoCmd += " --clean"
	}
	db, err := openStore(opts)
	if err != nil {
		return err
	}
	defer db.Close()
	target, artifacts, err := db.GetCheckpoint(cmd.Context(), cp.ID, project)
	if err != nil {
		return err
	}
	cfg, err := projectConfig(project)
	if err != nil {
		return err
	}
	state, err := stateRoot(opts)
	if err != nil {
		return err
	}
	manager := snapshot.Manager{Root: filepath.Join(state, "checkpoints")}

	if dryRun {
		report, err := manager.DryRun(cmd.Context(), target, artifacts, project, cfg, scope, clean)
		if err != nil {
			return err
		}
		useColor := ui.SnowAllowed() && ui.IsInteractiveTerminal(os.Stdin, os.Stdout)
		_, err = fmt.Fprint(cmd.OutOrStdout(), ui.RenderDryRunReport(report, useColor))
		return err
	}

	message := "Matching files are overwritten; later-created files are retained."
	if clean {
		message = "Matching files are overwritten and untracked files created later are removed, except configured exclusions."
	}
	if scope != snapshot.ScopeAll {
		message = fmt.Sprintf("Selective restore (--only=%s). %s", scope, message)
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), ui.Banner(fmt.Sprintf(
		"Restore checkpoint %s (%s) into %s. %s", cp.ID, cp.Label, project, message))); err != nil {
		return err
	}
	if !yes {
		confirmed, err := confirmAction(cmd.InOrStdin(), cmd.OutOrStdout(), "Continue?")
		if err != nil {
			return err
		}
		if !confirmed {
			recordFlightEvent(opts, flight.EventInput{
				Project:        project,
				EnvPatterns:    cfg.EnvFiles,
				AgentSource:    flight.AgentManual,
				CommandOrQuery: undoCmd,
				RiskLevel:      flight.RiskMedium,
				Action:         flight.ActionBlocked,
				CheckpointID:   cp.ID,
				DurationMS:     time.Since(start).Milliseconds(),
			})
			return errors.New("restore cancelled")
		}
	}
	if (scope == snapshot.ScopeAll || scope == snapshot.ScopeDB) && cfg.Environment == "prod" && hasDatabaseArtifacts(artifacts) {
		recordFlightEvent(opts, flight.EventInput{
			Project:        project,
			EnvPatterns:    cfg.EnvFiles,
			AgentSource:    flight.AgentManual,
			CommandOrQuery: undoCmd,
			RiskLevel:      flight.RiskCritical,
			Action:         flight.ActionBlocked,
			CheckpointID:   cp.ID,
			DurationMS:     time.Since(start).Milliseconds(),
		})
		return errors.New("refusing to restore database or Docker volume snapshots while environment is marked prod")
	}
	if scope == snapshot.ScopeAll || scope == snapshot.ScopeDB {
		for _, artifact := range artifacts {
			if artifact.Kind == "redis-rdb" {
				recordFlightEvent(opts, flight.EventInput{
					Project:        project,
					EnvPatterns:    cfg.EnvFiles,
					AgentSource:    flight.AgentManual,
					CommandOrQuery: undoCmd,
					RiskLevel:      flight.RiskHigh,
					Action:         flight.ActionBlocked,
					CheckpointID:   cp.ID,
					DurationMS:     time.Since(start).Milliseconds(),
				})
				return errors.New("checkpoint contains a Redis RDB; live Redis restore is not automated, so no restore was started")
			}
		}
	}
	pre, err := createCheckpointProtecting(cmd.Context(), opts, project, "pre-restore "+cp.ID[:8], cp.ID)
	if err != nil {
		return fmt.Errorf("create safety checkpoint before restore: %w", err)
	}
	err = manager.RestoreScope(cmd.Context(), target, artifacts, project, cfg, scope, clean)
	if err != nil {
		return fmt.Errorf("restore failed; safety checkpoint %s is available: %w", pre.ID, err)
	}
	if err := db.Audit(cmd.Context(), "checkpoint.restore", "cli", cp.ID); err != nil {
		return err
	}
	pruned, err := db.PruneCheckpoints(cmd.Context(), project, cfg.MaxCheckpoints, "")
	if err != nil {
		return err
	}
	for _, id := range pruned {
		if err := os.RemoveAll(filepath.Join(state, "checkpoints", id)); err != nil {
			return fmt.Errorf("remove pruned checkpoint artifacts %s: %w", id, err)
		}
	}
	recordFlightEvent(opts, flight.EventInput{
		Project:        project,
		EnvPatterns:    cfg.EnvFiles,
		AgentSource:    flight.AgentManual,
		CommandOrQuery: undoCmd,
		RiskLevel:      flight.RiskHigh,
		Action:         flight.ActionRestored,
		CheckpointID:   cp.ID,
		DurationMS:     time.Since(start).Milliseconds(),
	})
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Restored checkpoint %s. Safety checkpoint: %s\n", cp.ID, pre.ID)
	return err
}

func newDiffCommand(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "diff CHECKPOINT_ID",
		Short: "Show file changes between the workspace and a checkpoint",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			db, err := openStore(opts)
			if err != nil {
				return err
			}
			defer db.Close()
			cp, err := db.ResolveCheckpoint(cmd.Context(), project, args[0])
			if err != nil {
				return err
			}
			_, artifacts, err := db.GetCheckpoint(cmd.Context(), cp.ID, project)
			if err != nil {
				return err
			}
			cfg, err := projectConfig(project)
			if err != nil {
				return err
			}
			state, err := stateRoot(opts)
			if err != nil {
				return err
			}
			changes, err := (snapshot.Manager{Root: filepath.Join(state, "checkpoints")}).Diff(cmd.Context(), cp, artifacts, project, cfg)
			if err != nil {
				return err
			}
			if len(changes) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "No file differences")
				return err
			}
			for _, change := range changes {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", change.Status, change.Path); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func newPinCommand(opts *options, pin bool) *cobra.Command {
	action, verb := "unpin", "Unpinned"
	if pin {
		action, verb = "pin", "Pinned"
	}
	return &cobra.Command{
		Use:   action + " CHECKPOINT_ID",
		Short: action + " a checkpoint to protect it from retention pruning",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			db, err := openStore(opts)
			if err != nil {
				return err
			}
			defer db.Close()
			cp, err := db.ResolveCheckpoint(cmd.Context(), project, args[0])
			if err != nil {
				return err
			}
			if err := db.SetPinned(cmd.Context(), cp.ID, project, pin); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s checkpoint %s\n", verb, cp.ID)
			return err
		},
	}
}

func hasDatabaseArtifacts(artifacts []models.SnapshotArtifact) bool {
	for _, artifact := range artifacts {
		if artifact.Kind == "postgres" || artifact.Kind == "redis-rdb" || strings.HasPrefix(artifact.Kind, "docker-volume:") {
			return true
		}
	}
	return false
}

func newStatusCommand(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show project configuration and recent guard activity",
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			cfg, err := projectConfig(project)
			if err != nil {
				return err
			}
			db, err := openStore(opts)
			if err != nil {
				return err
			}
			defer db.Close()
			checkpoints, err := db.ListCheckpoints(cmd.Context(), project)
			if err != nil {
				return err
			}
			state, err := stateRoot(opts)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\nProject: %s\nEnvironment: %s\nCheckpoints: %d\nState: %s\n",
				ui.Header(project), ui.Sanitize(project), cfg.Environment, len(checkpoints), filepath.Join(state, "state.db")); err != nil {
				return err
			}
			events, err := db.RecentAudit(cmd.Context(), 5)
			if err != nil {
				return err
			}
			if len(events) > 0 {
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), "\nRecent activity:"); err != nil {
					return err
				}
				for _, event := range events {
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s  %-22s  %s\n", event.CreatedAt.Local().Format("15:04:05"), event.Action, ui.Sanitize(interceptor.Redact(event.Details))); err != nil {
						return err
					}
				}
			}
			return nil
		},
	}
}

func newWrapCommand(opts *options) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:                "try -- COMMAND [ARG...]",
		Short:              "Run a command with a checkpoint and confirmation before destructive actions",
		Args:               cobra.MinimumNArgs(1),
		DisableFlagParsing: false,
		RunE: func(cmd *cobra.Command, args []string) error {
			start := time.Now()
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), ui.Header(project)); err != nil {
				return err
			}
			rawCommand := strings.Join(args, " ")
			pol, hasPol, polErr := policy.LoadIfPresent(project)
			if polErr != nil {
				return polErr
			}
			destructive, reason := interceptor.DestructiveCommand(args)
			if interceptor.TargetsTutelaState(rawCommand) {
				recordFlightEvent(opts, flight.EventInput{
					Project:        project,
					AgentSource:    flight.AgentManual,
					CommandOrQuery: rawCommand,
					RiskLevel:      flight.RiskCritical,
					Action:         flight.ActionBlocked,
					DurationMS:     time.Since(start).Milliseconds(),
				})
				if hasPol {
					alerts.Dispatch(pol, alerts.AlertEvent{
						Event:   alerts.EventSelfProtect,
						Agent:   flight.AgentManual,
						Project: project,
						Command: rawCommand,
						Reason:  "Blocked attempt to access or delete Tutela state",
					})
				}
				return errors.New("commands targeting Tutela state are blocked")
			}
			if hasPol {
				if pat, matched := pol.MatchesBlockedCommand(rawCommand); matched {
					recordFlightEvent(opts, flight.EventInput{
						Project:        project,
						AgentSource:    flight.AgentManual,
						CommandOrQuery: rawCommand,
						RiskLevel:      flight.RiskHigh,
						Action:         flight.ActionBlocked,
						DurationMS:     time.Since(start).Milliseconds(),
					})
					return fmt.Errorf("command blocked by .tutela-policy.yaml (%s)", pat)
				}
			}
			checkpointOnly := !destructive && interceptor.ScriptRunnerCommand(args)
			if checkpointOnly {
				reason = "local script execution"
			}
			cfg, err := projectConfig(project)
			if err != nil {
				return err
			}
			if destructive && (cfg.Environment == "prod" || (hasPol && pol.Environment == "prod")) {
				recordFlightEvent(opts, flight.EventInput{
					Project:        project,
					EnvPatterns:    cfg.EnvFiles,
					AgentSource:    flight.AgentManual,
					CommandOrQuery: rawCommand,
					RiskLevel:      flight.RiskCritical,
					Action:         flight.ActionBlocked,
					DurationMS:     time.Since(start).Milliseconds(),
				})
				if hasPol {
					alerts.Dispatch(pol, alerts.AlertEvent{
						Event:       alerts.EventProdGuard,
						Agent:       flight.AgentManual,
						Project:     project,
						Command:     rawCommand,
						Reason:      "Blocked destructive command in prod environment",
						EnvPatterns: cfg.EnvFiles,
					})
				}
				return errors.New("destructive commands are blocked for projects marked prod")
			}
			db, err := openStore(opts)
			if err != nil {
				return err
			}
			defer db.Close()
			var before models.Checkpoint
			var blast *interceptor.BlastReport
			if destructive || checkpointOnly {
				if destructive {
					blast = interceptor.AnalyzeCommandBlastRadius(project, "", rawCommand)
					guardMsg := fmt.Sprintf("Guard detected %s: %s", reason, interceptor.Redact(rawCommand))
					if blast != nil && blast.Summary != "" {
						guardMsg += "\nBlast radius: " + blast.Summary
					}
					fmt.Fprintln(cmd.OutOrStdout(), ui.Banner(ui.Sanitize(guardMsg)))
					if !yes {
						confirmed, err := confirmAction(cmd.InOrStdin(), cmd.OutOrStdout(), "Create a checkpoint and run this command?")
						if err != nil {
							return err
						}
						if !confirmed {
							if err := db.Audit(cmd.Context(), "command.blocked", "wrap", reason); err != nil {
								return fmt.Errorf("record blocked command: %w", err)
							}
							recordFlightEvent(opts, flight.EventInput{
								Project:        project,
								EnvPatterns:    cfg.EnvFiles,
								AgentSource:    flight.AgentManual,
								CommandOrQuery: rawCommand,
								RiskLevel:      flight.RiskHigh,
								Action:         flight.ActionBlocked,
								DurationMS:     time.Since(start).Milliseconds(),
								BlastRadius:    toFlightBlastRadius(blast),
							})
							return errors.New("command blocked by Tutela")
						}
					}
				}
				before, err = createCheckpoint(cmd.Context(), opts, project, "before "+reason)
				if err != nil {
					return fmt.Errorf("command not run because checkpoint failed: %w", err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), ui.Banner("Checkpoint "+before.ID+" created before command execution"))
			}
			if err := db.Audit(cmd.Context(), "command.run", "wrap", interceptor.Redact(rawCommand)); err != nil {
				return err
			}
			child := exec.CommandContext(cmd.Context(), args[0], args[1:]...)
			child.Dir = project
			child.Stdin = cmd.InOrStdin()
			secrets := interceptor.LoadEnvSecrets(project, cfg.EnvFiles)
			outWriter, errWriter := wrapOutputWriters(cmd.OutOrStdout(), cmd.ErrOrStderr())
			stdoutFilter := interceptor.NewSecretRedactingWriter(outWriter, secrets)
			stderrFilter := interceptor.NewSecretRedactingWriter(errWriter, secrets)
			child.Stdout = stdoutFilter
			child.Stderr = stderrFilter
			runErr := child.Run()
			flushErr := errors.Join(stdoutFilter.Flush(), stderrFilter.Flush())
			if flushErr != nil {
				return fmt.Errorf("write redacted command output: %w", flushErr)
			}
			var wrappedErr error
			if err := runErr; err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) {
					wrappedErr = fmt.Errorf("wrapped command exited with code %d", exitErr.ExitCode())
				} else {
					wrappedErr = fmt.Errorf("run wrapped command: %w", err)
				}
			}
			rolledBack := false
			if destructive && before.ID != "" {
				checkpoint, artifacts, _, lines, err := checkpointDiff(cmd.Context(), opts, project, before.ID, cfg)
				if err != nil {
					return fmt.Errorf("summarize command impact: %w", err)
				}
				if cfg.InteractivePrompt && ui.IsInteractiveTerminal(os.Stdin, os.Stdout) {
					rollback, err := ui.ReviewChanges(project, lines, cfg.Snow)
					if err != nil {
						return err
					}
					if rollback {
						if err := rollbackCheckpoint(cmd.Context(), opts, project, checkpoint, artifacts, cfg); err != nil {
							return err
						}
						rolledBack = true
						recordFlightEvent(opts, flight.EventInput{
							Project:        project,
							EnvPatterns:    cfg.EnvFiles,
							Secrets:        secrets,
							AgentSource:    flight.AgentManual,
							CommandOrQuery: rawCommand,
							RiskLevel:      flight.RiskHigh,
							Action:         flight.ActionRestored,
							CheckpointID:   before.ID,
							DurationMS:     time.Since(start).Milliseconds(),
						})
						_, err = fmt.Fprintln(cmd.OutOrStdout(), "Rolled back to checkpoint "+checkpoint.ID)
						return err
					}
				} else {
					for _, line := range lines {
						if _, err := fmt.Fprintln(cmd.ErrOrStderr(), line); err != nil {
							return err
						}
					}
				}
			}
			if !rolledBack {
				action := flight.ActionAllowed
				risk := flight.RiskLow
				if before.ID != "" {
					action = flight.ActionCheckpointed
					if destructive {
						risk = flight.RiskHigh
					} else {
						risk = flight.RiskMedium
					}
				}
				if stdoutFilter.Redactions() > 0 || stderrFilter.Redactions() > 0 {
					action = flight.ActionRedacted
					risk = flight.RiskHigh
				}
				recordFlightEvent(opts, flight.EventInput{
					Project:        project,
					EnvPatterns:    cfg.EnvFiles,
					Secrets:        secrets,
					AgentSource:    flight.AgentManual,
					CommandOrQuery: rawCommand,
					RiskLevel:      risk,
					Action:         action,
					CheckpointID:   before.ID,
					DurationMS:     time.Since(start).Milliseconds(),
					BlastRadius:    toFlightBlastRadius(blast),
				})
			}
			if wrappedErr != nil {
				return wrappedErr
			}
			return nil
		},
	}
	cmd.Aliases = []string{"wrap"}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "approve destructive command after checkpoint without prompting")
	return cmd
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func wrapOutputWriters(out, errOut io.Writer) (io.Writer, io.Writer) {
	if out != nil && errOut != nil && reflect.TypeOf(out).Comparable() && reflect.TypeOf(errOut).Comparable() && out == errOut {
		shared := &syncWriter{w: out}
		return shared, shared
	}
	return out, errOut
}

func newProxyCommand(opts *options) *cobra.Command {
	var listen, target string
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Run a PostgreSQL TCP proxy that checkpoints before destructive SQL",
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			cfg, err := projectConfig(project)
			if err != nil {
				return err
			}
			pol, hasPol, polErr := policy.LoadIfPresent(project)
			if polErr != nil {
				return polErr
			}
			if cfg.Environment == "prod" {
				recordFlightEvent(opts, flight.EventInput{
					Project:        project,
					EnvPatterns:    cfg.EnvFiles,
					AgentSource:    flight.AgentProxy,
					CommandOrQuery: "tutela proxy",
					RiskLevel:      flight.RiskCritical,
					Action:         flight.ActionBlocked,
				})
				if hasPol {
					alerts.Dispatch(pol, alerts.AlertEvent{
						Event:       alerts.EventProdGuard,
						Agent:       flight.AgentProxy,
						Project:     project,
						Command:     "tutela proxy",
						Reason:      "PostgreSQL proxy is disabled for projects marked prod",
						EnvPatterns: cfg.EnvFiles,
					})
				}
				fmt.Fprintln(cmd.OutOrStdout(), ui.Banner("PostgreSQL proxy is disabled for projects marked prod"))
				return errors.New("refusing to start a write-inspecting proxy for an environment marked prod")
			}
			if target == "" {
				target = cfg.PostgresURL
			}
			if target == "" {
				target = "127.0.0.1:5432"
			}
			if strings.Contains(target, "://") {
				parsed, err := url.Parse(target)
				if err != nil {
					return fmt.Errorf("parse PostgreSQL target URL: %w", err)
				}
				if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
					return fmt.Errorf("unsupported PostgreSQL target URL scheme %q", parsed.Scheme)
				}
				if parsed.Port() == "" {
					target = net.JoinHostPort(parsed.Hostname(), "5432")
				} else {
					target = parsed.Host
				}
			}
			var isDestructive func(string) bool
			if hasPol {
				isDestructive = pol.IsDestructiveSQL
			}
			beforeQuery := func(ctx context.Context, query string) (string, error) {
				if hasPol && pol.Environment == "prod" && pol.SQLGuard.BlockDestructiveInProd {
					alerts.Dispatch(pol, alerts.AlertEvent{
						Event:       alerts.EventProdGuard,
						Agent:       flight.AgentProxy,
						Project:     project,
						Command:     query,
						Reason:      "Policy sql_guard.block_destructive_in_prod blocked SQL query",
						EnvPatterns: cfg.EnvFiles,
					})
					return "", errors.New("destructive SQL is blocked in prod by .tutela-policy.yaml")
				}
				cp, err := createCheckpoint(ctx, opts, project, "before destructive SQL")
				if err != nil {
					return "", err
				}
				blast := interceptor.AnalyzeSQLBlastRadius(query)
				banner := "Checkpoint " + cp.ID + " created before destructive SQL"
				if blast != nil && blast.Summary != "" {
					banner = fmt.Sprintf("Blast radius: %s · Checkpoint %s saved", blast.Summary, cp.ID)
				}
				fmt.Fprintln(cmd.ErrOrStderr(), ui.Banner(banner))
				return cp.ID, nil
			}
			onQuery := func(ev proxy.QueryEvent) {
				action := flight.ActionAllowed
				risk := flight.RiskLow
				var blast *interceptor.BlastReport
				if ev.Destructive {
					risk = sqlRiskLevel(ev.Query)
					blast = interceptor.AnalyzeSQLBlastRadius(ev.Query)
					if ev.Blocked {
						action = flight.ActionBlocked
					} else {
						action = flight.ActionCheckpointed
					}
				}
				recordFlightEvent(opts, flight.EventInput{
					Project:        project,
					EnvPatterns:    cfg.EnvFiles,
					AgentSource:    flight.AgentProxy,
					CommandOrQuery: ev.Query,
					RiskLevel:      risk,
					Action:         action,
					CheckpointID:   ev.CheckpointID,
					DurationMS:     ev.Duration.Milliseconds(),
					BlastRadius:    toFlightBlastRadius(blast),
				})
			}
			fmt.Fprintln(cmd.OutOrStdout(), ui.Mascot())
			server := proxy.Server{
				ListenAddr:    listen,
				TargetAddr:    target,
				BeforeQuery:   beforeQuery,
				IsDestructive: isDestructive,
				OnQuery:       onQuery,
				OnListening: func() error {
					_, err := fmt.Fprintln(cmd.OutOrStdout(), ui.Banner(fmt.Sprintf("PostgreSQL proxy listening on %s -> %s", listen, target)))
					return err
				},
				OnError: func(err error) {
					fmt.Fprintln(cmd.ErrOrStderr(), ui.Banner("PostgreSQL proxy connection error: "+err.Error()))
				},
			}
			return server.ListenAndServe(cmd.Context())
		},
	}
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:5433", "proxy listen address")
	cmd.Flags().StringVar(&target, "target", "", "PostgreSQL target host:port (defaults to config or 127.0.0.1:5432)")
	return cmd
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print Tutela version, build commit, build date, and Go runtime details",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "tutela %s\ncommit: %s\nbuilt:  %s\ngo:     %s (%s/%s)\n",
				ui.Version, ui.Commit, ui.BuildDate, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return err
		},
	}
}
