package cmd

import (
	"path/filepath"
	"strings"

	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/interceptor"
)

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

func sqlRiskLevel(query string) string {
	upper := strings.ToUpper(query)
	if strings.Contains(upper, "DROP") || strings.Contains(upper, "TRUNCATE") {
		return flight.RiskCritical
	}
	return flight.RiskHigh
}
