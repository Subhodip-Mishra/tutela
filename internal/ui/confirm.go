package ui

import (
	"fmt"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type confirmModel struct {
	agent, command, workingDirectory string
	snowEnabled                      bool
	flakes                           []snowflake
	allowed, decided                 bool
}

type confirmTimeoutMsg struct{}

var commandStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("229")).Width(64).Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("42")).Padding(0, 1)

func Confirm(agent, command, workingDirectory string, snow bool) (bool, error) {
	if !IsInteractiveTerminal(os.Stdin, os.Stdout) {
		return false, fmt.Errorf("confirmation requires an interactive terminal")
	}
	m := confirmModel{agent: Sanitize(agent), command: Sanitize(command), workingDirectory: Sanitize(workingDirectory), snowEnabled: snow && SnowAllowed(), flakes: newSnowflakes(42, 3)}
	model, err := tea.NewProgram(m).Run()
	if err != nil {
		return false, err
	}
	result, ok := model.(confirmModel)
	if !ok || !result.decided {
		return false, nil
	}
	return result.allowed, nil
}

func (m confirmModel) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.Tick(30*time.Second, func(time.Time) tea.Msg { return confirmTimeoutMsg{} })}
	if m.snowEnabled {
		cmds = append(cmds, snowTick())
	}
	return tea.Batch(cmds...)
}

func (m confirmModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case confirmTimeoutMsg:
		m.decided = true
		m.allowed = false
		return m, tea.Quit
	case snowTickMsg:
		m.flakes = advanceSnow(m.flakes, 42, 3)
		return m, snowTick()
	case tea.KeyMsg:
		switch strings.ToLower(msg.String()) {
		case "y", "enter":
			m.allowed, m.decided = true, true
			return m, tea.Quit
		case "n", "esc", "q", "ctrl+c":
			m.allowed, m.decided = false, true
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m confirmModel) View() string {
	var b strings.Builder
	if m.snowEnabled {
		b.WriteString(renderSnow(m.flakes, 42, 3))
		b.WriteString("\n")
	}
	b.WriteString(Header(m.workingDirectory))
	b.WriteString("\n")
	b.WriteString(titleStyle.Render("Tutela command review"))
	b.WriteString("\n")
	b.WriteString(muted.Render("Agent: " + m.agent))
	b.WriteString("\n\n")
	b.WriteString(commandStyle.Render(m.command))
	b.WriteString("\n\n")
	b.WriteString(selected.Render("[Y] Allow once"))
	b.WriteString("  ")
	b.WriteString(alertStyle.Render("[N] Block"))
	b.WriteString("\n")
	b.WriteString(muted.Render("Automatic block in 30 seconds"))
	b.WriteString("\n")
	return b.String()
}
