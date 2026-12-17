package cmd

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/policy"
)

// policyHTTPClient allows tests to inject a custom TLS client for sync tests.
var policyHTTPClient *http.Client

func newPolicyCommand(opts *options) *cobra.Command {
	parent := &cobra.Command{
		Use:   "policy",
		Short: "Manage declarative team guardrails (.tutela-policy.yaml)",
	}
	parent.AddCommand(
		newPolicyInitCommand(opts),
		newPolicyCheckCommand(opts),
		newPolicySyncCommand(opts),
	)
	return parent
}

func newPolicyInitCommand(opts *options) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create a commented default .tutela-policy.yaml in the project",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			written, err := policy.WriteDefault(project, force)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created %s\n", written)
			return err
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing .tutela-policy.yaml")
	return cmd
}

func newPolicyCheckCommand(opts *options) *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Validate .tutela-policy.yaml syntax, sync lock, and installed agent hooks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			policyPath := filepath.Join(project, policy.FileName)
			data, err := os.ReadFile(policyPath)
			if err != nil {
				return fmt.Errorf("read %s: %w", policyPath, err)
			}
			pol, err := policy.ParseAndValidate(data, true)
			if err != nil {
				return fmt.Errorf("policy validation failed: %w", err)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[OK] Policy syntax valid (environment=%s, blocked_commands=%d, protected_files=%d, sql_keywords=%d)\n",
				pol.Environment, len(pol.BlockedCommands), len(pol.ProtectedFiles), len(pol.SQLGuard.CheckpointBefore))

			if lockRec, hasLock, lockErr := policy.ReadLock(project); lockErr != nil {
				return fmt.Errorf("policy lock invalid: %w", lockErr)
			} else if hasLock {
				actualHash := policy.SHA256Hex(data)
				if !strings.EqualFold(actualHash, lockRec.SHA256) {
					return fmt.Errorf("policy lock SHA-256 mismatch: .tutela-policy.yaml (%s) does not match .tutela-policy.lock (%s)", actualHash, lockRec.SHA256)
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[OK] Policy SHA-256 matches lock (%s)\n", lockRec.SHA256[:12])
			}

			installedCount := 0
			for _, agent := range []string{"claude", "cursor", "codex"} {
				hookPath := filepath.Join(project, filepath.FromSlash(hookConfigPaths[agent]))
				installed, hookErr := agentHookInstalled(hookPath, agent)
				if hookErr != nil {
					return fmt.Errorf("inspect %s hook (%s): %w", agent, hookPath, hookErr)
				}
				if installed {
					installedCount++
					if agent == "cursor" {
						if err := verifyCursorFailClosed(hookPath); err != nil {
							return err
						}
					}
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[OK] %s hook active (%s)\n", agent, hookPath)
				}
			}
			if installedCount == 0 {
				return fmt.Errorf("no active Tutela agent hooks found in %s (run `tutela hook install claude|cursor|codex`)", project)
			}
			return nil
		},
	}
}

func verifyCursorFailClosed(path string) error {
	root, err := readHookConfig(path)
	if err != nil {
		return err
	}
	_, items, err := hookItems(root, "cursor")
	if err != nil {
		return err
	}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if cmdStr, _ := m["command"].(string); strings.Contains(cmdStr, "tutela hook cursor") {
			if failClosed, _ := m["failClosed"].(bool); !failClosed {
				return fmt.Errorf("cursor hook in %s must set failClosed: true to match policy enforcement", path)
			}
		}
	}
	return nil
}

func newPolicySyncCommand(opts *options) *cobra.Command {
	var expectedSHA string
	cmd := &cobra.Command{
		Use:   "sync HTTPS_URL",
		Short: "Fetch and lock a remote team policy with SHA-256 verification",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			pol, rec, err := policy.SyncRemote(project, args[0], expectedSHA, policyHTTPClient)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Synced policy from %s (environment=%s, sha256=%s)\n",
				rec.URL, pol.Environment, rec.SHA256)
			return err
		},
	}
	cmd.Flags().StringVar(&expectedSHA, "sha256", "", "expected SHA-256 hex digest of the remote policy")
	return cmd
}
