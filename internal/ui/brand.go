package ui

import (
	"os"
	"strings"
	"unicode"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
)

const mascotArt = `    ▄██████▄
  ▄███▀██▀███▄
  ████████████
  ██▀██▀▀██▀██`

// Build-time metadata injected via -ldflags during release builds.
var (
	Version   = "v0.2.0"
	Commit    = "dev"
	BuildDate = "unknown"
)

var (
	mascotStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	alertStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	snowWhite   = lipgloss.NewStyle().Foreground(lipgloss.Color("255"))
	snowCyan    = lipgloss.NewStyle().Foreground(lipgloss.Color("117"))
)

func Mascot() string {
	return mascotStyle.Render(mascotArt)
}

func Header(workingDirectory string) string {
	info := lipgloss.JoinVertical(lipgloss.Left,
		lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42")).Render("Tutela "+Version),
		muted.Render("Local Vault · AES-256 & Shadow-Git"),
		muted.Render(Sanitize(workingDirectory)),
	)
	return lipgloss.JoinHorizontal(lipgloss.Top, Mascot(), "  ", info)
}

func Banner(message string) string {
	return Mascot() + "\n" + alertStyle.Render(Sanitize(message))
}

func Sanitize(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
}

func IsInteractiveTerminal(in, out *os.File) bool {
	return in != nil && out != nil && isatty.IsTerminal(in.Fd()) && isatty.IsTerminal(out.Fd())
}

func SnowAllowed() bool { return os.Getenv("NO_COLOR") == "" }

type snowflake struct {
	x, y  int
	step  int
	glyph string
}

func newSnowflakes(width, height int) []snowflake {
	if width < 1 || height < 1 {
		return nil
	}
	glyphs := []string{"·", "*", "❄"}
	flakes := make([]snowflake, 12)
	for i := range flakes {
		flakes[i] = snowflake{x: (i*11 + 3) % width, y: (i*7 + 1) % height, glyph: glyphs[i%len(glyphs)]}
	}
	return flakes
}

func advanceSnow(flakes []snowflake, width, height int) []snowflake {
	if width < 1 || height < 1 {
		return nil
	}
	for i := range flakes {
		flakes[i].step++
		if flakes[i].step%2 != (i+1)%2 {
			continue
		}
		flakes[i].y++
		flakes[i].x = (flakes[i].x + (i % 3) - 1 + width) % width
		if flakes[i].y >= height {
			flakes[i].y = 0
		}
	}
	return flakes
}

func renderSnow(flakes []snowflake, width, height int) string {
	if width < 1 || height < 1 {
		return ""
	}
	cells := make([][]string, height)
	for y := range cells {
		cells[y] = make([]string, width)
	}
	for _, flake := range flakes {
		if flake.x >= 0 && flake.x < width && flake.y >= 0 && flake.y < height {
			style := snowWhite
			if flake.y%2 == 0 {
				style = snowCyan
			}
			cells[flake.y][flake.x] = style.Render(flake.glyph)
		}
	}
	var b strings.Builder
	for y, row := range cells {
		for _, cell := range row {
			if cell == "" {
				b.WriteByte(' ')
			} else {
				b.WriteString(cell)
			}
		}
		if y < len(cells)-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}
