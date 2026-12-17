package ui

import (
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/subhodip/tutela/internal/flight"
)

var (
	badgeLow      = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	badgeMedium   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	badgeHigh     = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("208"))
	badgeCritical = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))

	actionBlocked    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))
	actionCheckpoint = lipgloss.NewStyle().Foreground(lipgloss.Color("117"))
	actionRedacted   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	actionRestored   = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
)

func RenderLogsTable(entries []flight.Entry, workingDirectory string, useColor bool) string {
	var b strings.Builder
	b.WriteString(Header(workingDirectory))
	b.WriteString("\n\n")
	b.WriteString(titleStyle.Render("AI Agent Flight Recorder"))
	b.WriteString("\n\n")
	if len(entries) == 0 {
		b.WriteString(muted.Render("No matching Flight Recorder events."))
		b.WriteByte('\n')
		return b.String()
	}

	headers := []string{"SEQ", "WHEN", "RISK", "AGENT", "ACTION", "CP", "MS", "COMMAND / QUERY"}
	rows := make([][]string, len(entries))
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = len(h)
	}
	for i, e := range entries {
		cpShort := "-"
		if e.CheckpointID != "" {
			cpShort = e.CheckpointID
			if len(cpShort) > 7 {
				cpShort = cpShort[:7]
			}
			cpShort = "#" + cpShort
		}
		cmdText := Sanitize(e.CommandOrQuery)
		if len(cmdText) > 64 {
			cmdText = cmdText[:61] + "..."
		}
		riskBadge := formatRiskBadge(e.RiskLevel, useColor)
		actionBadge := formatActionBadge(e.Action, useColor)
		row := []string{
			fmt.Sprintf("%d", e.Seq),
			formatEntryTime(e.TimestampUTC),
			riskBadge,
			Sanitize(e.AgentSource),
			actionBadge,
			cpShort,
			fmt.Sprintf("%d", e.DurationMS),
			cmdText,
		}
		rows[i] = row
		for col, val := range row {
			if w := lipgloss.Width(val); w > widths[col] {
				widths[col] = w
			}
		}
	}

	b.WriteString(formatLogRow(headers, widths))
	b.WriteByte('\n')
	for _, row := range rows {
		b.WriteString(formatLogRow(row, widths))
		b.WriteByte('\n')
	}
	return b.String()
}

func formatLogRow(row []string, widths []int) string {
	var b strings.Builder
	for col, val := range row {
		b.WriteString(val)
		if col < len(row)-1 {
			if pad := widths[col] - lipgloss.Width(val); pad > 0 {
				b.WriteString(strings.Repeat(" ", pad))
			}
			b.WriteString("  ")
		}
	}
	return b.String()
}

func formatRiskBadge(risk string, useColor bool) string {
	label := fmt.Sprintf("[%s]", strings.ToUpper(risk))
	if !useColor {
		return label
	}
	switch strings.ToLower(risk) {
	case flight.RiskCritical:
		return badgeCritical.Render(label)
	case flight.RiskHigh:
		return badgeHigh.Render(label)
	case flight.RiskMedium:
		return badgeMedium.Render(label)
	default:
		return badgeLow.Render(label)
	}
}

func formatActionBadge(action string, useColor bool) string {
	if !useColor {
		return action
	}
	switch strings.ToLower(action) {
	case flight.ActionBlocked:
		return actionBlocked.Render(action)
	case flight.ActionRedacted:
		return actionRedacted.Render(action)
	case flight.ActionCheckpointed:
		return actionCheckpoint.Render(action)
	case flight.ActionRestored:
		return actionRestored.Render(action)
	default:
		return action
	}
}

func formatEntryTime(ts string) string {
	parsed, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return ts
	}
	return parsed.Local().Format("2006-01-02 15:04:05")
}

type logsModel struct {
	entries          []flight.Entry
	cursor           int
	showDetail       bool
	workingDirectory string
	snowEnabled      bool
	flakes           []snowflake
}

func LogsTUI(entries []flight.Entry, snow bool, workingDirectory string) error {
	if !IsInteractiveTerminal(os.Stdin, os.Stdout) {
		return nil
	}
	cursor := 0
	if len(entries) > 0 {
		cursor = len(entries) - 1
	}
	m := logsModel{
		entries:          entries,
		cursor:           cursor,
		workingDirectory: workingDirectory,
		snowEnabled:      snow && SnowAllowed(),
		flakes:           newSnowflakes(42, 3),
	}
	_, err := tea.NewProgram(m).Run()
	return err
}

func (m logsModel) Init() tea.Cmd {
	if m.snowEnabled {
		return snowTick()
	}
	return nil
}

func (m logsModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case snowTickMsg:
		m.flakes = advanceSnow(m.flakes, 42, 3)
		return m, snowTick()
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "enter", " ":
			if len(m.entries) > 0 {
				m.showDetail = !m.showDetail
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

func (m logsModel) View() string {
	var b strings.Builder
	if m.snowEnabled {
		b.WriteString(renderSnow(m.flakes, 42, 3))
		b.WriteByte('\n')
	}
	b.WriteString(Header(m.workingDirectory))
	b.WriteString("\n\n")
	b.WriteString(titleStyle.Render("AI Agent Flight Recorder"))
	b.WriteString("\n\n")
	if len(m.entries) == 0 {
		b.WriteString(muted.Render("No matching Flight Recorder events."))
		b.WriteString("\n\n")
		b.WriteString(muted.Render("Press q to quit"))
		return b.String()
	}

	start := 0
	const window = 14
	if len(m.entries) > window {
		start = m.cursor - window/2
		if start < 0 {
			start = 0
		}
		if start+window > len(m.entries) {
			start = len(m.entries) - window
		}
	}
	end := start + window
	if end > len(m.entries) {
		end = len(m.entries)
	}

	for i := start; i < end; i++ {
		e := m.entries[i]
		cmdText := Sanitize(e.CommandOrQuery)
		if len(cmdText) > 54 {
			cmdText = cmdText[:51] + "..."
		}
		line := fmt.Sprintf("#%-4d %s %s %-11s %-12s %s",
			e.Seq, formatEntryTime(e.TimestampUTC),
			formatRiskBadge(e.RiskLevel, SnowAllowed()),
			Sanitize(e.AgentSource), formatActionBadge(e.Action, SnowAllowed()), cmdText)
		if i == m.cursor {
			line = selected.Render("> " + line)
		} else {
			line = "  " + line
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}

	if m.showDetail && m.cursor < len(m.entries) {
		e := m.entries[m.cursor]
		b.WriteByte('\n')
		b.WriteString(titleStyle.Render(fmt.Sprintf("Event #%d (%s)", e.Seq, e.EventID)))
		b.WriteByte('\n')
		b.WriteString(fmt.Sprintf("Host/User: %s / %s  |  Duration: %dms  |  Checkpoint: %s\n",
			Sanitize(e.Hostname), Sanitize(e.OSUser), e.DurationMS, e.CheckpointID))
		b.WriteString(fmt.Sprintf("Command:   %s\n", Sanitize(e.CommandOrQuery)))
		b.WriteString(muted.Render(fmt.Sprintf("PrevHash:  %s\nEntryHash: %s", e.PrevHash, e.EntryHash)))
		b.WriteByte('\n')
	}

	b.WriteByte('\n')
	b.WriteString(muted.Render("Use ↑/↓ or j/k to navigate · Enter to toggle details · q to quit"))
	return b.String()
}
