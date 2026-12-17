package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/internal/snapshot"
	"github.com/subhodip/tutela/internal/store"
	"github.com/subhodip/tutela/internal/ui"
	"github.com/subhodip/tutela/pkg/models"
)

type options struct {
	project  string
	stateDir string
}

func Execute() error {
	root, err := newRoot()
	if err != nil {
		return err
	}
	return root.Execute()
}

func newRoot() (*cobra.Command, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("find home directory: %w", err)
	}
	stateDir := filepath.Join(home, ".tutela")
	if _, err := os.Stat(stateDir); errors.Is(err, os.ErrNotExist) {
		legacy := filepath.Join(home, ".safeguard")
		if _, legacyErr := os.Stat(legacy); legacyErr == nil {
			stateDir = legacy
		}
	}
	opts := &options{stateDir: stateDir}
	root := &cobra.Command{
		Use:           "tutela",
		Version:       ui.Version,
		Short:         "Local-first time-machine & security firewall for AI coding agents",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVarP(&opts.project, "project", "C", ".", "project directory")
	root.PersistentFlags().StringVar(&opts.stateDir, "state-dir", opts.stateDir, "Tutela state directory")
	root.AddCommand(newInitCommand(opts), newCheckpointCommand(opts), newTimelineCommand(opts),
		newUndoCommand(opts), newDiffCommand(opts), newPinCommand(opts, true), newPinCommand(opts, false),
		newStatusCommand(opts), newWrapCommand(opts), newProxyCommand(opts), newHookCommand(opts),
		newLogsCommand(opts), newPolicyCommand(opts), newExportCommand(opts), newImportCommand(opts),
		newVersionCommand(), newConfirmCommand(), newReviewCommand(), newDoctorCommand(opts))
	return root, nil
}

func projectPath(opts *options) (string, error) {
	path, err := filepath.Abs(opts.project)
	if err != nil {
		return "", fmt.Errorf("resolve project directory: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("inspect project directory: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("project path %s is not a directory", path)
	}
	return filepath.Clean(path), nil
}

func openStore(opts *options) (*store.Store, error) {
	root, err := stateRoot(opts)
	if err != nil {
		return nil, err
	}
	return store.Open(filepath.Join(root, "state.db"))
}

func stateRoot(opts *options) (string, error) {
	root, err := filepath.Abs(opts.stateDir)
	if err != nil {
		return "", fmt.Errorf("resolve state directory: %w", err)
	}
	return filepath.Clean(root), nil
}

func projectConfig(project string) (config.Config, error) { return config.Load(project) }

func createCheckpoint(ctx context.Context, opts *options, project, label string) (models.Checkpoint, error) {
	return createCheckpointProtecting(ctx, opts, project, label, "")
}

func createCheckpointProtecting(ctx context.Context, opts *options, project, label, protectID string) (models.Checkpoint, error) {
	cfg, err := projectConfig(project)
	if err != nil {
		return models.Checkpoint{}, err
	}
	root, err := stateRoot(opts)
	if err != nil {
		return models.Checkpoint{}, err
	}
	manager := snapshot.Manager{Root: filepath.Join(root, "checkpoints")}
	cp, artifacts, err := manager.Create(ctx, project, label, cfg)
	if err != nil {
		return models.Checkpoint{}, err
	}
	db, err := openStore(opts)
	if err != nil {
		if cleanupErr := os.RemoveAll(filepath.Join(manager.Root, cp.ID)); cleanupErr != nil {
			return cp, errors.Join(err, fmt.Errorf("remove unregistered checkpoint artifacts: %w", cleanupErr))
		}
		return cp, err
	}
	defer db.Close()
	if err := db.CreateCheckpoint(ctx, cp, artifacts); err != nil {
		if cleanupErr := os.RemoveAll(filepath.Join(manager.Root, cp.ID)); cleanupErr != nil {
			return cp, errors.Join(err, fmt.Errorf("remove unregistered checkpoint artifacts: %w", cleanupErr))
		}
		return cp, err
	}
	pruned, err := db.PruneCheckpoints(ctx, project, cfg.MaxCheckpoints, protectID)
	if err != nil {
		return cp, err
	}
	for _, id := range pruned {
		if err := os.RemoveAll(filepath.Join(manager.Root, id)); err != nil {
			return cp, fmt.Errorf("remove pruned checkpoint artifacts %s: %w", id, err)
		}
	}
	return cp, nil
}

func confirmAction(in io.Reader, out io.Writer, prompt string) (bool, error) {
	if _, err := fmt.Fprintf(out, "%s [y/N] ", prompt); err != nil {
		return false, err
	}
	var answer string
	if _, err := fmt.Fscanln(in, &answer); err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("read confirmation: %w", err)
	}
	return answer == "y" || answer == "Y" || answer == "yes" || answer == "YES", nil
}
