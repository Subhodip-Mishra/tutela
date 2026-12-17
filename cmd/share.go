package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/policy"
	"github.com/subhodip/tutela/internal/snapshot"
	"github.com/subhodip/tutela/internal/ui"
)

func newExportCommand(opts *options) *cobra.Command {
	var outPath string
	var sanitize bool
	cmd := &cobra.Command{
		Use:   "export CHECKPOINT_ID",
		Short: "Export a sanitized portable .tutela archive (code + DB, key-only .env.example)",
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
			target, artifacts, err := db.GetCheckpoint(cmd.Context(), cp.ID, project)
			if err != nil {
				return err
			}
			cfg, err := projectConfig(project)
			if err != nil {
				return err
			}
			if outPath == "" {
				shortID := cp.ID
				if len(shortID) > 8 {
					shortID = shortID[:8]
				}
				outPath = shortID + ".tutela"
			}
			state, err := stateRoot(opts)
			if err != nil {
				return err
			}
			start := time.Now()
			manager := snapshot.Manager{Root: filepath.Join(state, "checkpoints")}
			manifest, err := manager.ExportSanitized(cmd.Context(), target, artifacts, project, cfg, outPath, sanitize)
			if err != nil {
				return err
			}
			recordFlightEvent(opts, flight.EventInput{
				Project:        project,
				EnvPatterns:    cfg.EnvFiles,
				AgentSource:    flight.AgentManual,
				CommandOrQuery: "tutela export " + cp.ID + " --out " + outPath,
				RiskLevel:      flight.RiskLow,
				Action:         flight.ActionCheckpointed,
				CheckpointID:   cp.ID,
				DurationMS:     time.Since(start).Milliseconds(),
			})
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Exported sanitized snapshot %s to %s (postgres=%t, env_templates=%d)\n",
				cp.ID, outPath, manifest.HasPostgres, len(manifest.EnvTemplates))
			return err
		},
	}
	cmd.Flags().StringVar(&outPath, "out", "", "output .tutela archive path")
	cmd.Flags().BoolVar(&sanitize, "sanitize", true, "strip .env secret values and scan workspace files before writing")
	return cmd
}

func newImportCommand(opts *options) *cobra.Command {
	var yes bool
	var only string
	cmd := &cobra.Command{
		Use:   "import ARCHIVE_FILE",
		Short: "Safely import a shared sanitized .tutela snapshot (takes a safety checkpoint first)",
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
				if err := os.MkdirAll(project, 0700); err != nil {
					return fmt.Errorf("create project directory for import: %w", err)
				}
			} else if statErr != nil {
				return fmt.Errorf("inspect project directory: %w", statErr)
			} else if !info.IsDir() {
				return fmt.Errorf("project path %s is not a directory", project)
			}
			archivePath, err := filepath.Abs(args[0])
			if err != nil {
				return fmt.Errorf("resolve archive path: %w", err)
			}
			cfg, err := projectConfig(project)
			if err != nil {
				return err
			}
			if pol, hasPol, polErr := policy.LoadIfPresent(project); polErr != nil {
				return polErr
			} else if hasPol && pol.Environment == "prod" && (scope == snapshot.ScopeAll || scope == snapshot.ScopeDB) {
				return errors.New("refusing to import database state while .tutela-policy.yaml environment is prod")
			}

			if _, err := fmt.Fprintln(cmd.OutOrStdout(), ui.Banner(fmt.Sprintf("Import shared snapshot %s into %s", filepath.Base(archivePath), project))); err != nil {
				return err
			}
			if !yes {
				confirmed, err := confirmAction(cmd.InOrStdin(), cmd.OutOrStdout(), "Create a safety checkpoint and import?")
				if err != nil {
					return err
				}
				if !confirmed {
					return errors.New("import cancelled")
				}
			}

			start := time.Now()
			safety, err := createCheckpoint(cmd.Context(), opts, project, "pre-import "+strings.TrimSuffix(filepath.Base(archivePath), filepath.Ext(archivePath)))
			if err != nil {
				return fmt.Errorf("create safety checkpoint before import: %w", err)
			}
			state, err := stateRoot(opts)
			if err != nil {
				return err
			}
			manager := snapshot.Manager{Root: filepath.Join(state, "checkpoints")}
			manifest, err := manager.ImportShared(cmd.Context(), archivePath, project, cfg, scope)
			if err != nil {
				return fmt.Errorf("import failed; safety checkpoint %s is available: %w", safety.ID, err)
			}
			recordFlightEvent(opts, flight.EventInput{
				Project:        project,
				EnvPatterns:    cfg.EnvFiles,
				AgentSource:    flight.AgentManual,
				CommandOrQuery: "tutela import " + filepath.Base(archivePath),
				RiskLevel:      flight.RiskMedium,
				Action:         flight.ActionRestored,
				CheckpointID:   safety.ID,
				DurationMS:     time.Since(start).Milliseconds(),
			})
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Imported shared snapshot %s (postgres=%t). Safety checkpoint: %s\n",
				manifest.CheckpointID, manifest.HasPostgres, safety.ID)
			return err
		},
	}
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "skip interactive confirmation")
	cmd.Flags().StringVar(&only, "only", "all", "selective import scope: all, code, or db")
	return cmd
}
