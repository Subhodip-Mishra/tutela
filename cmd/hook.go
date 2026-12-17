package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/alerts"
	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/interceptor"
	"github.com/subhodip/tutela/internal/policy"
	"github.com/subhodip/tutela/internal/ui"
)

const maxHookInput = 1 << 20

type agentHookInput struct {
	CWD            string          `json:"cwd"`
	ToolName       string          `json:"tool_name"`
	Command        string          `json:"command"`
	Shell          string          `json:"shell"`
	WorkspaceRoots []string        `json:"workspace_roots"`
	ToolInput      json.RawMessage `json:"tool_input"`
}

type hookToolInput struct {
	Command string `json:"command"`
}

func newHookCommand(opts *options) *cobra.Command {
	parent := &cobra.Command{
		Use:   "hook",
		Short: "Install agent hooks or inspect agent shell commands",
	}
	parent.AddCommand(newAgentHookCommand(opts, "claude"), newAgentHookCommand(opts, "cursor"), newAgentHookCommand(opts, "codex"))
	parent.AddCommand(newPostAgentHookCommand(opts, "claude"), newPostAgentHookCommand(opts, "cursor"), newPostAgentHookCommand(opts, "codex"))
	parent.AddCommand(newHookManagementCommand(opts, "install"), newHookManagementCommand(opts, "uninstall"), newHookManagementCommand(opts, "status"))
	return parent
}

func newPostAgentHookCommand(opts *options, agent string) *cobra.Command {
	return &cobra.Command{Use: "post " + agent, Short: "Summarize changes after a guarded command", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInput+1))
		if err != nil || len(data) > maxHookInput {
			return writePostHookResult(cmd.OutOrStdout(), agent, "", false)
		}
		var input agentHookInput
		if err := json.Unmarshal(data, &input); err != nil {
			return writePostHookResult(cmd.OutOrStdout(), agent, "", false)
		}
		command := input.Command
		if len(input.ToolInput) > 0 {
			var toolInput hookToolInput
			if json.Unmarshal(input.ToolInput, &toolInput) == nil && toolInput.Command != "" {
				command = toolInput.Command
			}
		}
		project := input.CWD
		if project == "" && len(input.WorkspaceRoots) > 0 {
			project = input.WorkspaceRoots[0]
		}
		if project == "" {
			project = opts.project
		}
		original := opts.project
		opts.project = project
		project, err = projectPath(opts)
		opts.project = original
		if err != nil {
			return writePostHookResult(cmd.OutOrStdout(), agent, "", false)
		}
		checkpointID, found, err := recentCommandCheckpoint(cmd.Context(), opts, project, agent, command)
		if err != nil {
			return err
		}
		if !found {
			return writePostHookResult(cmd.OutOrStdout(), agent, "", false)
		}
		cfg, err := projectConfig(project)
		if err != nil {
			return err
		}
		cp, artifacts, changes, lines, err := checkpointDiff(cmd.Context(), opts, project, checkpointID, cfg)
		if err != nil {
			return err
		}
		if len(changes) == 0 {
			return writePostHookResult(cmd.OutOrStdout(), agent, strings.Join(lines, "\n"), false)
		}
		rollback := false
		if cfg.InteractivePrompt {
			rollback, err = runReviewPopup(project, lines, cfg.Snow)
			if err != nil {
				rollback = false
			}
		}
		if rollback {
			start := time.Now()
			if err := rollbackCheckpoint(cmd.Context(), opts, project, cp, artifacts, cfg); err != nil {
				return writePostHookResult(cmd.OutOrStdout(), agent, "Rollback failed: "+err.Error(), false)
			}
			_ = auditHookEvent(cmd.Context(), opts, agent, "agent.command.rolled_back", cp.ID+" "+interceptor.Redact(command))
			recordFlightEvent(opts, flight.EventInput{
				Project:        project,
				EnvPatterns:    cfg.EnvFiles,
				AgentSource:    agent,
				CommandOrQuery: command,
				RiskLevel:      flight.RiskHigh,
				Action:         flight.ActionRestored,
				CheckpointID:   cp.ID,
				DurationMS:     time.Since(start).Milliseconds(),
			})
			return writePostHookResult(cmd.OutOrStdout(), agent, "Rolled back to checkpoint "+cp.ID, true)
		}
		_ = auditHookEvent(cmd.Context(), opts, agent, "agent.command.reviewed", cp.ID+" "+interceptor.Redact(command))
		return writePostHookResult(cmd.OutOrStdout(), agent, strings.Join(lines, "\n"), false)
	}}
}

func writePostHookResult(out io.Writer, agent, summary string, rolledBack bool) error {
	response := map[string]any{"continue": true, "summary": summary, "rolled_back": rolledBack}
	if agent == "claude" || agent == "codex" {
		response = map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PostToolUse", "additionalContext": summary, "rolledBack": rolledBack}}
	}
	return json.NewEncoder(out).Encode(response)
}

func newAgentHookCommand(opts *options, agent string) *cobra.Command {
	return &cobra.Command{
		Use:   agent,
		Short: "Inspect agent shell hooks and checkpoint before destructive commands",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			start := time.Now()
			data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookInput+1))
			if err != nil {
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not read hook input")
			}
			if len(data) > maxHookInput {
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela hook input exceeded the size limit")
			}
			var input agentHookInput
			if err := json.Unmarshal(data, &input); err != nil {
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not parse hook input")
			}
			command := input.Command
			if len(input.ToolInput) > 0 {
				var toolInput hookToolInput
				if err := json.Unmarshal(input.ToolInput, &toolInput); err == nil && toolInput.Command != "" {
					command = toolInput.Command
				}
			}
			if command == "" {
				return nil
			}
			rawProject := input.CWD
			if rawProject == "" && len(input.WorkspaceRoots) > 0 {
				rawProject = input.WorkspaceRoots[0]
			}
			if rawProject == "" {
				rawProject = opts.project
			}
			var blast *interceptor.BlastReport
			logEvent := func(project string, envPatterns []string, risk, action, cpID string) {
				recordFlightEvent(opts, flight.EventInput{
					Project:        project,
					EnvPatterns:    envPatterns,
					AgentSource:    agent,
					CommandOrQuery: command,
					RiskLevel:      risk,
					Action:         action,
					CheckpointID:   cpID,
					DurationMS:     time.Since(start).Milliseconds(),
					BlastRadius:    toFlightBlastRadius(blast),
				})
			}
			pol, hasPol, polErr := policy.LoadIfPresent(resolveFlightProject(opts, rawProject))
			if polErr != nil {
				logEvent(rawProject, nil, flight.RiskHigh, flight.ActionBlocked, "")
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela team policy validation failed: "+polErr.Error())
			}
			sendAlert := func(event, proj, why, cpID string, envPatterns []string) {
				if !hasPol {
					return
				}
				alerts.Dispatch(pol, alerts.AlertEvent{
					Event:        event,
					Agent:        agent,
					Project:      proj,
					Command:      command,
					Reason:       why,
					CheckpointID: cpID,
					EnvPatterns:  envPatterns,
				})
			}
			shell := input.Shell
			if shell == "" && strings.Contains(strings.ToLower(input.ToolName), "powershell") {
				shell = "powershell"
			}
			if interceptor.ReadsSecretData(shell, command) {
				logEvent(rawProject, nil, flight.RiskCritical, flight.ActionBlocked, "")
				sendAlert(alerts.EventBlockedSecret, rawProject, "Secret Leak Firewall blocked .env read", "", nil)
				return writeHookDenial(cmd.OutOrStdout(), agent, "Secret Leak Firewall: reading .env is blocked by Tutela")
			}
			if hasPol {
				if targetFile, matched := pol.ReadsProtectedFile(shell, command); matched {
					logEvent(rawProject, nil, flight.RiskCritical, flight.ActionBlocked, "")
					sendAlert(alerts.EventBlockedSecret, rawProject, "Policy protected_files blocked access to "+targetFile, "", nil)
					return writeHookDenial(cmd.OutOrStdout(), agent, "Secret Leak Firewall: reading protected file is blocked by .tutela-policy.yaml")
				}
			}
			destructive, reason, err := interceptor.DestructiveShellCommand(shell, command)
			if err != nil {
				logEvent(rawProject, nil, flight.RiskHigh, flight.ActionBlocked, "")
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not safely parse this shell command")
			}
			if reason == "Tutela state protection" {
				logEvent(rawProject, nil, flight.RiskCritical, flight.ActionBlocked, "")
				sendAlert(alerts.EventSelfProtect, rawProject, "Blocked attempt to access or delete Tutela state", "", nil)
				return writeHookDenial(cmd.OutOrStdout(), agent, "Commands targeting Tutela state are blocked")
			}
			if hasPol {
				if pat, matched := pol.MatchesBlockedCommand(command); matched {
					logEvent(rawProject, nil, flight.RiskHigh, flight.ActionBlocked, "")
					return writeHookDenial(cmd.OutOrStdout(), agent, "Policy Guard: command matched blocked_commands ("+pat+")")
				}
			}
			checkpointOnly := false
			if !destructive {
				checkpointOnly, err = interceptor.ScriptRunnerShellCommand(shell, command)
				if err != nil {
					logEvent(rawProject, nil, flight.RiskHigh, flight.ActionBlocked, "")
					return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not safely parse this shell command")
				}
				if checkpointOnly {
					reason = "local script execution"
				}
			}
			if !destructive && !checkpointOnly {
				logEvent(rawProject, nil, flight.RiskLow, flight.ActionAllowed, "")
				if agent == "cursor" {
					return writeCursorApproval(cmd.OutOrStdout(), "", "the shell command matched the Tutela filter and needs review")
				}
				return nil
			}
			project := rawProject
			original := opts.project
			opts.project = project
			project, err = projectPath(opts)
			opts.project = original
			if err != nil {
				logEvent(rawProject, nil, flight.RiskHigh, flight.ActionBlocked, "")
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not resolve the agent project directory")
			}
			if destructive {
				blast = interceptor.AnalyzeCommandBlastRadius(project, shell, command)
			}
			cfg, err := projectConfig(project)
			if err != nil {
				logEvent(project, nil, flight.RiskHigh, flight.ActionBlocked, "")
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not load project safety configuration")
			}
			if cfg.Environment == "prod" || (hasPol && pol.Environment == "prod") {
				if err := auditHookEvent(cmd.Context(), opts, agent, "agent.command.blocked", interceptor.Redact(command)); err != nil {
					logEvent(project, cfg.EnvFiles, flight.RiskCritical, flight.ActionBlocked, "")
					sendAlert(alerts.EventProdGuard, project, "Blocked destructive command in prod environment", "", cfg.EnvFiles)
					return writeHookDenial(cmd.OutOrStdout(), agent, "Destructive commands are blocked for projects marked prod; Tutela could not persist the audit event")
				}
				logEvent(project, cfg.EnvFiles, flight.RiskCritical, flight.ActionBlocked, "")
				sendAlert(alerts.EventProdGuard, project, "Blocked destructive command in prod environment", "", cfg.EnvFiles)
				return writeHookDenial(cmd.OutOrStdout(), agent, "Destructive commands are blocked for projects marked prod")
			}
			cp, err := createCheckpoint(cmd.Context(), opts, project, "before agent "+reason)
			if err != nil {
				logEvent(project, cfg.EnvFiles, flight.RiskHigh, flight.ActionBlocked, "")
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not create a checkpoint; command denied")
			}
			if err := auditHookEvent(cmd.Context(), opts, agent, "agent.command.checkpoint", cp.ID+" "+interceptor.Redact(command)); err != nil {
				logEvent(project, cfg.EnvFiles, flight.RiskHigh, flight.ActionBlocked, cp.ID)
				return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not persist the audit event; command denied")
			}
			if checkpointOnly {
				logEvent(project, cfg.EnvFiles, flight.RiskMedium, flight.ActionCheckpointed, cp.ID)
				if agent == "cursor" {
					return writeHookAllow(cmd.OutOrStdout(), agent)
				}
				return nil
			}
			if destructive && blast != nil && blast.Summary != "" {
				if hasDistinctStderr(cmd) {
					_, _ = fmt.Fprintln(cmd.ErrOrStderr(), ui.Banner(fmt.Sprintf("Blast radius: %s · Checkpoint %s saved", blast.Summary, cp.ID)))
				}
			}
			if cfg.InteractivePrompt {
				allowed, promptErr := launchConfirmationPopup(agent, command, project, cfg.Snow)
				if promptErr != nil || !allowed {
					if err := auditHookEvent(cmd.Context(), opts, agent, "agent.command.denied", cp.ID+" "+interceptor.Redact(command)); err != nil {
						logEvent(project, cfg.EnvFiles, flight.RiskHigh, flight.ActionBlocked, cp.ID)
						return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela confirmation was unavailable or declined; command denied")
					}
					logEvent(project, cfg.EnvFiles, flight.RiskHigh, flight.ActionBlocked, cp.ID)
					return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela confirmation was unavailable, timed out, or declined; command denied")
				}
				if err := auditHookEvent(cmd.Context(), opts, agent, "agent.command.allowed", cp.ID+" "+interceptor.Redact(command)); err != nil {
					logEvent(project, cfg.EnvFiles, flight.RiskHigh, flight.ActionBlocked, cp.ID)
					return writeHookDenial(cmd.OutOrStdout(), agent, "Tutela could not persist the approval event; command denied")
				}
				logEvent(project, cfg.EnvFiles, flight.RiskHigh, flight.ActionCheckpointed, cp.ID)
				return writeHookAllow(cmd.OutOrStdout(), agent)
			}
			logEvent(project, cfg.EnvFiles, flight.RiskHigh, flight.ActionCheckpointed, cp.ID)
			if agent == "cursor" {
				cursorReason := reason
				if blast != nil && blast.Summary != "" {
					cursorReason = reason + " (" + blast.Summary + ")"
				}
				return writeCursorApproval(cmd.OutOrStdout(), cp.ID, cursorReason)
			}
			return nil
		},
	}
}

func hasDistinctStderr(cmd *cobra.Command) bool {
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	if out == nil || errOut == nil {
		return errOut != nil
	}
	if reflect.TypeOf(out).Comparable() && reflect.TypeOf(errOut).Comparable() {
		return out != errOut
	}
	return true
}

func writeHookAllow(out io.Writer, agent string) error {
	var response any
	switch agent {
	case "cursor":
		response = map[string]any{"continue": true, "permission": "allow"}
	default:
		response = map[string]any{"hookSpecificOutput": map[string]string{"hookEventName": "PreToolUse", "permissionDecision": "allow"}}
	}
	return json.NewEncoder(out).Encode(response)
}

func auditHookEvent(ctx context.Context, opts *options, agent, action, details string) error {
	db, err := openStore(opts)
	if err != nil {
		return err
	}
	auditErr := db.Audit(ctx, action, agent, details)
	closeErr := db.Close()
	return errors.Join(auditErr, closeErr)
}

func writeHookDenial(out io.Writer, agent, reason string) error {
	var response any
	switch agent {
	case "claude":
		response = map[string]any{
			"hookSpecificOutput": map[string]string{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": reason,
			},
		}
	case "cursor":
		response = map[string]any{
			"continue":      true,
			"permission":    "deny",
			"user_message":  reason,
			"agent_message": reason,
		}
	default:
		response = map[string]any{
			"hookSpecificOutput": map[string]string{
				"hookEventName":            "PreToolUse",
				"permissionDecision":       "deny",
				"permissionDecisionReason": reason,
			},
		}
	}
	return json.NewEncoder(out).Encode(response)
}

func writeCursorApproval(out io.Writer, checkpointID, reason string) error {
	response := map[string]any{
		"continue":      true,
		"permission":    "ask",
		"user_message":  "Tutela " + cursorCheckpointMessage(checkpointID, reason),
		"agent_message": "Tutela " + cursorCheckpointMessage(checkpointID, reason),
	}
	return json.NewEncoder(out).Encode(response)
}

func cursorCheckpointMessage(checkpointID, reason string) string {
	if checkpointID == "" {
		return reason + "."
	}
	return "checkpoint " + checkpointID + " created before " + reason + "; request user approval before continuing."
}
