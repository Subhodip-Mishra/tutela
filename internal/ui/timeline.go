package ui

import (
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/subhodip/tutela/pkg/models"
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	selected   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("229"))
	muted      = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
)

type TimelineEntry struct {
	Checkpoint models.Checkpoint
	Artifacts  []models.SnapshotArtifact
}

type TimelineSelection struct {
	Checkpoint models.Checkpoint
	Scope      string
}

type PreviewFunc func(cp models.Checkpoint, scope string) (string, error)

type timelineModel struct {
	entries          []TimelineEntry
	cursor           int
	selected         bool
	confirming       bool
	scope            string
	preview          string
	previewErr       string
	previewFn        PreviewFunc
	workingDirectory string
	snowEnabled      bool
	flakes           []snowflake
}

type snowTickMsg time.Time

func snowTick() tea.Cmd {
	return tea.Tick(500*time.Millisecond, func(t time.Time) tea.Msg { return snowTickMsg(t) })
}

func Timeline(checkpoints []models.Checkpoint) (models.Checkpoint, bool, error) {
	return TimelineWithSnow(checkpoints, true, "")
}

func TimelineWithSnow(checkpoints []models.Checkpoint, snow bool, workingDirectory string) (models.Checkpoint, bool, error) {
	entries := make([]TimelineEntry, len(checkpoints))
	for i, cp := range checkpoints {
		entries[i].Checkpoint = cp
	}
	return TimelineWithEntries(entries, snow, workingDirectory)
}

func TimelineWithEntries(entries []TimelineEntry, snow bool, workingDirectory string) (models.Checkpoint, bool, error) {
	sel, ok, err := TimelineWithScope(entries, snow, workingDirectory, nil)
	return sel.Checkpoint, ok, err
}

func TimelineWithScope(entries []TimelineEntry, snow bool, workingDirectory string, previewFn PreviewFunc) (TimelineSelection, bool, error) {
	if !IsInteractiveTerminal(os.Stdin, os.Stdout) {
		return TimelineSelection{}, false, nil
	}
	model, err := tea.NewProgram(timelineModel{
		entries:          entries,
		scope:            "all",
		previewFn:        previewFn,
		workingDirectory: workingDirectory,
		snowEnabled:      snow && SnowAllowed(),
		flakes:           newSnowflakes(42, 3),
	}).Run()
	if err != nil {
		return TimelineSelection{}, false, err
	}
	result, ok := model.(timelineModel)
	if !ok || !result.selected || len(result.entries) == 0 {
		return TimelineSelection{}, false, nil
	}
	return TimelineSelection{
		Checkpoint: result.entries[result.cursor].Checkpoint,
		Scope:      result.scope,
	}, true, nil
}

func (m timelineModel) Init() tea.Cmd {
	if m.snowEnabled {
		return snowTick()
	}
	return nil
}

func (m timelineModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch key := message.(type) {
	case snowTickMsg:
		m.flakes = advanceSnow(m.flakes, 42, 3)
		return m, snowTick()
	case tea.KeyMsg:
		if m.confirming {
			switch key.String() {
			case "y", "Y":
				m.selected = true
				return m, tea.Quit
			case "p", "P":
				m.loadPreview()
			case "n", "N", "esc", "q", "ctrl+c":
				m.confirming = false
				m.preview = ""
				m.previewErr = ""
			}
			return m, nil
		}
		switch key.String() {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "enter":
			if len(m.entries) > 0 {
				m.scope = "all"
				m.confirming = true
				m.preview, m.previewErr = "", ""
			}
		case "c", "C":
			if len(m.entries) > 0 {
				m.scope = "code"
				m.confirming = true
				m.preview, m.previewErr = "", ""
			}
		case "d", "D":
			if len(m.entries) > 0 {
				m.scope = "db"
				m.confirming = true
				m.preview, m.previewErr = "", ""
			}
		case "e", "E":
			if len(m.entries) > 0 {
				m.scope = "env"
				m.confirming = true
				m.preview, m.previewErr = "", ""
			}
		case "p", "P":
			if len(m.entries) > 0 {
				if m.scope == "" {
					m.scope = "all"
				}
				m.confirming = true
				m.loadPreview()
			}
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.entries)-1 {
				m.cursor++
			}
		}
	}
	return m, nil
}

func (m *timelineModel) loadPreview() {
	if m.previewFn == nil || len(m.entries) <= m.cursor {
		return
	}
	text, err := m.previewFn(m.entries[m.cursor].Checkpoint, m.scope)
	if err != nil {
		m.previewErr = err.Error()
		m.preview = ""
		return
	}
	m.preview = text
	m.previewErr = ""
}

func (m timelineModel) View() string {
	var b strings.Builder
	if m.snowEnabled {
		b.WriteString(renderSnow(m.flakes, 42, 3))
		b.WriteByte('\n')
	}
	b.WriteString(Header(m.workingDirectory))
	b.WriteByte('\n')
	b.WriteString(muted.Render("Select a restore point and press Enter to roll back your project."))
	b.WriteString("\n\n")
	b.WriteString(titleStyle.Render("Tutela checkpoints"))
	b.WriteString("\n\n")
	if len(m.entries) == 0 {
		b.WriteString(muted.Render("No checkpoints yet. Run `tutela checkpoint` to create one."))
	} else {
		rows := make([][5]string, len(m.entries))
		widths := [5]int{1, len("WHEN"), len("LABEL"), len("SHORT ID"), len("WHAT'S SAVED")}
		for i, entry := range m.entries {
			cp := entry.Checkpoint
			shortID := cp.ID
			if len(shortID) > 7 {
				shortID = shortID[:7]
			}
			row := [5]string{fmt.Sprint(i + 1), relativeTime(cp.CreatedAt), Sanitize(cp.Label), "#" + shortID, artifactSummary(entry.Artifacts)}
			rows[i] = row
			for col, value := range row {
				if n := lipgloss.Width(value); n > widths[col] {
					widths[col] = n
				}
			}
		}
		b.WriteString("  ")
		b.WriteString(formatTimelineRow([5]string{"#", "WHEN", "LABEL", "SHORT ID", "WHAT'S SAVED"}, widths))
		b.WriteByte('\n')
		for i, row := range rows {
			line := formatTimelineRow(row, widths)
			if i == m.cursor {
				line = selected.Render("> " + line)
			} else {
				line = "  " + line
			}
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	b.WriteByte('\n')
	if m.confirming && len(m.entries) > m.cursor {
		entry := m.entries[m.cursor]
		cp := entry.Checkpoint
		shortID := cp.ID
		if len(shortID) > 7 {
			shortID = shortID[:7]
		}
		if m.preview != "" {
			b.WriteString(m.preview)
			b.WriteByte('\n')
		} else if m.previewErr != "" {
			b.WriteString(alertStyle.Render("Preview unavailable: " + Sanitize(m.previewErr)))
			b.WriteString("\n\n")
		}
		scopeLabel := m.scope
		if scopeLabel == "" || scopeLabel == "all" {
			scopeLabel = artifactSummary(entry.Artifacts)
		} else {
			scopeLabel = "only=" + scopeLabel
		}
		prompt := fmt.Sprintf("Restore #%s (%s)? %s will be replaced. [y/N]", shortID, Sanitize(cp.Label), scopeLabel)
		if m.previewFn != nil {
			prompt += " (p=dry-run)"
		}
		b.WriteString(titleStyle.Render(prompt))
	} else {
		b.WriteString(muted.Render("↑/↓ or j/k navigate · Enter full · c code · d db · e env · p dry-run · q quit"))
	}
	return b.String()
}

func formatTimelineRow(row [5]string, widths [5]int) string {
	var b strings.Builder
	for col, value := range row {
		b.WriteString(value)
		if col < len(row)-1 {
			if padding := widths[col] - lipgloss.Width(value); padding > 0 {
				b.WriteString(strings.Repeat(" ", padding))
			}
			b.WriteString("  ")
		}
	}
	return b.String()
}

func relativeTime(t time.Time) string {
	elapsed := time.Since(t)
	if elapsed < time.Minute {
		return "Just now"
	}
	if elapsed < time.Hour {
		minutes := int(elapsed / time.Minute)
		return fmt.Sprintf("%d min%s ago", minutes, plural(minutes))
	}
	if elapsed < 24*time.Hour {
		hours := int(elapsed / time.Hour)
		return fmt.Sprintf("%d hour%s ago", hours, plural(hours))
	}
	days := int(elapsed / (24 * time.Hour))
	return fmt.Sprintf("%d day%s ago", days, plural(days))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func artifactSummary(artifacts []models.SnapshotArtifact) string {
	code, env, database := len(artifacts) == 0, false, false
	for _, artifact := range artifacts {
		switch {
		case artifact.Kind == "project":
			code = true
		case artifact.Kind == "environment":
			env = true
		case artifact.Kind == "postgres", artifact.Kind == "redis-rdb", strings.HasPrefix(artifact.Kind, "docker-volume:"):
			database = true
		}
	}
	parts := make([]string, 0, 3)
	if code {
		parts = append(parts, "Code")
	}
	if env {
		parts = append(parts, ".env")
	}
	if database {
		parts = append(parts, "DB")
	}
	if len(parts) == 0 {
		return "Code"
	}
	return strings.Join(parts, " + ")
}
