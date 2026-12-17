package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/ui"
)

func newLogsCommand(opts *options) *cobra.Command {
	var (
		blockedOnly bool
		risk        string
		since       string
		agent       string
		limit       int
		plain       bool
		verify      bool
		exportFmt   string
		outPath     string
	)
	cmd := &cobra.Command{
		Use:   "logs",
		Short: "Inspect, verify, or export the tamper-evident AI Agent Flight Recorder log",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			state, err := stateRoot(opts)
			if err != nil {
				return err
			}
			logPath, err := flight.LogPath(state, project)
			if err != nil {
				return err
			}

			if verify {
				res, err := flight.Verify(logPath)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "[OK] Flight Recorder hash chain verified: %d entries intact (%s)\n", res.Entries, res.Path)
				return err
			}

			sinceDur, err := parseSinceDuration(since)
			if err != nil {
				return err
			}
			riskLevels := parseRiskFilter(risk)
			effectiveLimit := limit
			if exportFmt != "" && !cmd.Flags().Changed("limit") {
				effectiveLimit = 0
			}

			entries, err := flight.Read(logPath)
			if err != nil {
				return err
			}
			filtered := flight.ApplyFilter(entries, flight.Filter{
				BlockedOnly: blockedOnly,
				RiskLevels:  riskLevels,
				Since:       sinceDur,
				Agent:       agent,
				Limit:       effectiveLimit,
			}, time.Now().UTC())

			if exportFmt != "" {
				return exportFlightLogs(cmd, filtered, exportFmt, outPath)
			}

			cfg, cfgErr := projectConfig(project)
			snow := cfgErr == nil && cfg.Snow
			if !plain && ui.IsInteractiveTerminal(os.Stdin, os.Stdout) {
				return ui.LogsTUI(filtered, snow, project)
			}
			useColor := ui.SnowAllowed() && ui.IsInteractiveTerminal(os.Stdin, os.Stdout)
			_, err = fmt.Fprint(cmd.OutOrStdout(), ui.RenderLogsTable(filtered, project, useColor))
			return err
		},
	}
	cmd.Flags().BoolVar(&blockedOnly, "blocked", false, "show only blocked events")
	cmd.Flags().StringVar(&risk, "risk", "", "filter by risk level (e.g. high|critical or high,critical)")
	cmd.Flags().StringVar(&since, "since", "", "filter events within a lookback window (e.g. 24h, 7d, 30m)")
	cmd.Flags().StringVar(&agent, "agent", "", "filter by agent source (claude-code, cursor, codex, proxy, manual)")
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum number of recent entries to display")
	cmd.Flags().BoolVar(&plain, "plain", false, "print a non-interactive table instead of opening the TUI")
	cmd.Flags().BoolVar(&verify, "verify", false, "verify the SHA-256 hash chain integrity of the log")
	cmd.Flags().StringVar(&exportFmt, "export", "", "export filtered logs as json or csv")
	cmd.Flags().StringVar(&outPath, "out", "", "output file path for --export (defaults to stdout)")
	return cmd
}

func parseRiskFilter(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == '|' || r == ','
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseSinceDuration(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	if strings.HasSuffix(strings.ToLower(raw), "d") {
		daysStr := strings.TrimSuffix(strings.ToLower(raw), "d")
		days, err := strconv.Atoi(daysStr)
		if err == nil && days >= 0 {
			return time.Duration(days) * 24 * time.Hour, nil
		}
	}
	if dur, err := time.ParseDuration(raw); err == nil {
		if dur < 0 {
			return 0, errors.New("--since duration must not be negative")
		}
		return dur, nil
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		dur := time.Since(ts)
		if dur < 0 {
			return 0, nil
		}
		return dur, nil
	}
	return 0, fmt.Errorf("invalid --since value %q (expected duration like 24h or 7d)", raw)
}

func exportFlightLogs(cmd *cobra.Command, entries []flight.Entry, format, outPath string) error {
	format = strings.ToLower(strings.TrimSpace(format))
	if format != "json" && format != "csv" {
		return fmt.Errorf("unsupported export format %q (expected json or csv)", format)
	}
	dest := cmd.OutOrStdout()
	var file *os.File
	if outPath != "" && outPath != "-" {
		absOut, err := filepath.Abs(outPath)
		if err != nil {
			return fmt.Errorf("resolve export output path: %w", err)
		}
		if err := os.MkdirAll(filepath.Dir(absOut), 0700); err != nil {
			return fmt.Errorf("create export directory: %w", err)
		}
		file, err = os.OpenFile(absOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return fmt.Errorf("open export output file: %w", err)
		}
		dest = file
	}
	var exportErr error
	if format == "json" {
		exportErr = flight.ExportJSON(dest, entries)
	} else {
		exportErr = flight.ExportCSV(dest, entries)
	}
	if file != nil {
		closeErr := file.Close()
		if exportErr != nil {
			return exportErr
		}
		if closeErr != nil {
			return closeErr
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Exported %d Flight Recorder entries (%s) to %s\n", len(entries), format, outPath)
		return err
	}
	return exportErr
}
