package cmd

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/interceptor"
	"github.com/subhodip/tutela/internal/snapshot"
	"github.com/subhodip/tutela/internal/ui"
	"github.com/subhodip/tutela/pkg/models"
)

func resolveFlightProject(opts *options, candidate string) string {
	if candidate == "" {
		candidate = opts.project
	}
	if candidate == "" {
		candidate = "."
	}
	abs, err := filepath.Abs(candidate)
	if err != nil {
		return candidate
	}
	return filepath.Clean(abs)
}

func recordFlightEvent(opts *options, input flight.EventInput) {
	input.Project = resolveFlightProject(opts, input.Project)
	if len(input.EnvPatterns) == 0 && input.Project != "" {
		if cfg, err := projectConfig(input.Project); err == nil {
			input.EnvPatterns = cfg.EnvFiles
		}
	}
	state, err := stateRoot(opts)
	if err != nil {
		return
	}
	_, _ = flight.Append(state, input)
}

func toFlightBlastRadius(r *interceptor.BlastReport) *flight.BlastRadius {
	if r == nil {
		return nil
	}
	return &flight.BlastRadius{
		Operation:      r.Operation,
		EstimatedFiles: r.EstimatedFiles,
		Targets:        append([]string(nil), r.Targets...),
		Summary:        r.Summary,
	}
}

func sqlRiskLevel(query string) string {
	upper := strings.ToUpper(query)
	if strings.Contains(upper, "DROP") || strings.Contains(upper, "TRUNCATE") {
		return flight.RiskCritical
	}
	return flight.RiskHigh
}

func analyzeCommandImpact(project, shell, command string) *interceptor.BlastReport {
	return interceptor.AnalyzeCommandBlastRadius(project, shell, command)
}

func analyzeSQLImpact(query string) *interceptor.BlastReport {
	return interceptor.AnalyzeSQLBlastRadius(query)
}

func formatBlastWarningBanner(blast *interceptor.BlastReport, checkpointID string) string {
	if blast != nil && blast.Summary != "" {
		return fmt.Sprintf("Blast radius: %s · Checkpoint %s saved", blast.Summary, checkpointID)
	}
	return "Checkpoint " + checkpointID + " created"
}

func checkpointDiff(ctx context.Context, opts *options, project, checkpointID string, cfg config.Config) (models.Checkpoint, []models.SnapshotArtifact, []snapshot.FileChange, []string, error) {
	db, err := openStore(opts)
	if err != nil {
		return models.Checkpoint{}, nil, nil, nil, err
	}
	defer db.Close()
	cp, artifacts, err := db.GetCheckpoint(ctx, checkpointID, project)
	if err != nil {
		return cp, nil, nil, nil, err
	}
	root, err := stateRoot(opts)
	if err != nil {
		return cp, nil, nil, nil, err
	}
	changes, err := (snapshot.Manager{Root: filepath.Join(root, "checkpoints")}).Diff(ctx, cp, artifacts, project, cfg)
	if err != nil {
		return cp, nil, nil, nil, err
	}
	lines := formatImpactSummary(changes, cfg.EnvFiles)
	return cp, artifacts, changes, lines, nil
}

func formatImpactSummary(changes []snapshot.FileChange, envPatterns []string) []string {
	counts := map[string]int{"added": 0, "modified": 0, "deleted": 0}
	env := make([]string, 0)
	for _, change := range changes {
		counts[change.Status]++
		if isEnvironmentPath(change.Path, envPatterns) {
			env = append(env, change.Status+" "+change.Path)
		}
	}
	lines := []string{fmt.Sprintf("Files changed: %d added, %d modified, %d deleted", counts["added"], counts["modified"], counts["deleted"])}
	if len(env) == 0 {
		lines = append(lines, "Environment files: unchanged")
	} else {
		lines = append(lines, "Environment files: "+strings.Join(env, ", "))
	}
	for _, change := range changes {
		lines = append(lines, change.Status+"  "+ui.Sanitize(change.Path))
	}
	if len(changes) == 0 {
		lines = append(lines, "No project or environment changes detected.")
	}
	if len(lines) > 16 {
		lines = append(lines[:15], fmt.Sprintf("… and %d more changed paths", len(changes)-13))
	}
	return lines
}

func isEnvironmentPath(path string, patterns []string) bool {
	base := filepath.Base(filepath.FromSlash(path))
	for _, pattern := range patterns {
		pattern = filepath.Base(filepath.FromSlash(pattern))
		if ok, _ := filepath.Match(pattern, base); ok {
			return true
		}
	}
	return false
}

func rollbackCheckpoint(ctx context.Context, opts *options, project string, cp models.Checkpoint, artifacts []models.SnapshotArtifact, cfg config.Config) error {
	if cfg.Environment == "prod" {
		return fmt.Errorf("automatic rollback is disabled for projects marked prod")
	}
	safety, err := createCheckpointProtecting(ctx, opts, project, "safety before automatic rollback", cp.ID)
	if err != nil {
		return fmt.Errorf("create safety checkpoint before rollback: %w", err)
	}
	root, err := stateRoot(opts)
	if err != nil {
		return err
	}
	manager := snapshot.Manager{Root: filepath.Join(root, "checkpoints")}
	if err := manager.RestoreClean(ctx, cp, artifacts, project, cfg); err != nil {
		return fmt.Errorf("rollback failed; safety checkpoint %s is available: %w", safety.ID, err)
	}
	return nil
}

func recentCommandCheckpoint(ctx context.Context, opts *options, project, agent, command string) (string, bool, error) {
	db, err := openStore(opts)
	if err != nil {
		return "", false, err
	}
	defer db.Close()
	events, err := db.RecentAudit(ctx, 500)
	if err != nil {
		return "", false, err
	}
	want := interceptor.Redact(command)
	for _, event := range events {
		if event.Action != "agent.command.checkpoint" || event.Actor != agent {
			continue
		}
		id, detail, ok := strings.Cut(event.Details, " ")
		if !ok || !strings.HasSuffix(detail, want) {
			continue
		}
		var cp models.Checkpoint
		checkpoints, err := db.ListCheckpoints(ctx, project)
		if err != nil {
			return "", false, err
		}
		for _, candidate := range checkpoints {
			if candidate.ID == id {
				cp = candidate
				break
			}
		}
		if cp.ID != "" {
			return cp.ID, true, nil
		}
	}
	return "", false, nil
}
