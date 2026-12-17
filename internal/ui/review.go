package ui

import (
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

type reviewModel struct {
	workingDirectory  string
	lines             []string
	snowEnabled       bool
	flakes            []snowflake
	rollback, decided bool
}

type reviewTimeoutMsg struct{}

func ReviewChanges(workingDirectory string, lines []string, snow bool) (bool, error) {
	if !IsInteractiveTerminal(os.Stdin, os.Stdout) {
		return false, fmt.Errorf("review requires an interactive terminal")
	}
	m := reviewModel{workingDirectory: Sanitize(workingDirectory), lines: lines, snowEnabled: snow && SnowAllowed(), flakes: newSnowflakes(42, 3)}
	model, err := tea.NewProgram(m).Run()
	if err != nil {
		return false, err
	}
	result, ok := model.(reviewModel)
	if !ok || !result.decided {
		return false, nil
	}
	return result.rollback, nil
}

func (m reviewModel) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.Tick(30*time.Second, func(time.Time) tea.Msg { return reviewTimeoutMsg{} })}
	if m.snowEnabled {
		cmds = append(cmds, snowTick())
	}
	return tea.Batch(cmds...)
}

func (m reviewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case reviewTimeoutMsg:
		m.decided, m.rollback = true, false
		return m, tea.Quit
	case snowTickMsg:
		m.flakes = advanceSnow(m.flakes, 42, 3)
		return m, snowTick()
	case tea.KeyMsg:
		switch strings.ToLower(msg.String()) {
		case "k", "enter":
			m.decided, m.rollback = true, false
			return m, tea.Quit
		case "r":
			m.decided, m.rollback = true, true
			return m, tea.Quit
		case "q", "esc", "ctrl+c":
			m.decided, m.rollback = true, false
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m reviewModel) View() string {
	var b strings.Builder
	if m.snowEnabled {
		b.WriteString(renderSnow(m.flakes, 42, 3))
		b.WriteByte('\n')
	}
	b.WriteString(Header(m.workingDirectory))
	b.WriteString("\n\n")
	b.WriteString(titleStyle.Render("Command impact review"))
	b.WriteString("\n")
	for _, line := range m.lines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("\n")
	b.WriteString(selected.Render("[K] Keep changes"))
	b.WriteString("  ")
	b.WriteString(alertStyle.Render("[R] Rollback immediately"))
	b.WriteString("\n")
	b.WriteString(muted.Render("Auto keep after 30 seconds"))
	b.WriteByte('\n')
	return b.String()
}
