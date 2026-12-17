package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/subhodip/tutela/internal/snapshot"
)

var (
	dryAddStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	dryModStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	dryDelStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))
	drySectionHead = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("117"))
)

// RenderDryRunReport formats a selective undo dry-run summary showing code files,
// .env key names (never secret values), and database targets without applying changes.
func RenderDryRunReport(r snapshot.DryRunReport, useColor bool) string {
	var b strings.Builder
	shortID := r.CheckpointID
	if len(shortID) > 8 {
		shortID = shortID[:8]
	}
	heading := fmt.Sprintf("Dry-run restore preview: #%s (%s) [scope=%s]", shortID, Sanitize(r.Label), r.Scope)
	if useColor {
		b.WriteString(titleStyle.Render(heading))
	} else {
		b.WriteString(heading)
	}
	b.WriteString("\n\n")

	paint := func(st lipgloss.Style, text string) string {
		if useColor {
			return st.Render(text)
		}
		return text
	}

	if r.Scope == snapshot.ScopeAll || r.Scope == snapshot.ScopeCode {
		b.WriteString(paint(drySectionHead, "Workspace code:"))
		b.WriteByte('\n')
		if len(r.CodeAdded) == 0 && len(r.CodeModified) == 0 && len(r.CodeDeleted) == 0 {
			b.WriteString("  No workspace code changes.\n")
		} else {
			for _, p := range r.CodeAdded {
				b.WriteString("  " + paint(dryAddStyle, "+ restore ") + Sanitize(p) + "\n")
			}
			for _, p := range r.CodeModified {
				b.WriteString("  " + paint(dryModStyle, "~ overwrite ") + Sanitize(p) + "\n")
			}
			for _, p := range r.CodeDeleted {
				b.WriteString("  " + paint(dryDelStyle, "- delete ") + Sanitize(p) + "\n")
			}
		}
		if !r.Clean && r.CodeRetained > 0 {
			b.WriteString(fmt.Sprintf("  (%d untracked file(s) created later will be retained; pass --clean to remove)\n", r.CodeRetained))
		}
		b.WriteByte('\n')
	}

	if r.Scope == snapshot.ScopeAll || r.Scope == snapshot.ScopeEnv {
		b.WriteString(paint(drySectionHead, "Environment vault (.env keys only):"))
		b.WriteByte('\n')
		if len(r.EnvChanges) == 0 {
			if len(r.EnvFiles) == 0 {
				b.WriteString("  No .env changes.\n")
			} else {
				b.WriteString(fmt.Sprintf("  .env keys match checkpoint (%s).\n", strings.Join(r.EnvFiles, ", ")))
			}
		} else {
			for _, c := range r.EnvChanges {
				prefix := "~ "
				st := dryModStyle
				switch c.Status {
				case "added":
					prefix, st = "+ ", dryAddStyle
				case "removed":
					prefix, st = "- ", dryDelStyle
				}
				b.WriteString(fmt.Sprintf("  %s %s (%s)\n", paint(st, prefix+Sanitize(c.Key)), Sanitize(c.File), c.Status))
			}
		}
		b.WriteByte('\n')
	}

	if r.Scope == snapshot.ScopeAll || r.Scope == snapshot.ScopeDB {
		b.WriteString(paint(drySectionHead, "Database & volumes:"))
		b.WriteByte('\n')
		if len(r.DBTargets) == 0 {
			b.WriteString("  No database or volume snapshots in scope.\n")
		} else {
			for _, db := range r.DBTargets {
				b.WriteString(fmt.Sprintf("  %s %s (%s)\n", paint(dryModStyle, "~ "+db.Kind), Sanitize(db.Target), db.Note))
				if len(db.Tables) > 0 {
					b.WriteString("    Tables: " + Sanitize(strings.Join(db.Tables, ", ")) + "\n")
				}
			}
		}
		b.WriteByte('\n')
	}

	b.WriteString("No changes were applied (--dry-run).")
	b.WriteByte('\n')
	return b.String()
}
