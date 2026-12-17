package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/subhodip/tutela/internal/ui"
)

const promptTimeout = 30 * time.Second

// launchConfirmationPopup is replaceable in tests so a test never opens a GUI.
var launchConfirmationPopup = runConfirmationPopup

func newConfirmCommand() *cobra.Command {
	var agent, command, workingDirectory, resultPath string
	var snow bool
	cmd := &cobra.Command{
		Use:    "confirm",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			allowed, err := ui.Confirm(agent, command, workingDirectory, snow)
			if err != nil {
				return err
			}
			decision := "deny"
			if allowed {
				decision = "allow"
			}
			return os.WriteFile(resultPath, []byte(decision), 0600)
		},
	}
	cmd.Flags().StringVar(&agent, "agent", "", "agent name")
	cmd.Flags().StringVar(&command, "command", "", "command under review")
	cmd.Flags().StringVar(&workingDirectory, "cwd", "", "working directory")
	cmd.Flags().StringVar(&resultPath, "result", "", "confirmation result file")
	cmd.Flags().BoolVar(&snow, "snow", true, "show animated snow")
	return cmd
}

func newReviewCommand() *cobra.Command {
	var workingDirectory, summaryFile, resultPath string
	var snow bool
	cmd := &cobra.Command{Use: "review", Hidden: true, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		data, err := os.ReadFile(summaryFile)
		if err != nil {
			return err
		}
		var lines []string
		if err := json.Unmarshal(data, &lines); err != nil {
			return err
		}
		rollback, err := ui.ReviewChanges(workingDirectory, lines, snow)
		if err != nil {
			return err
		}
		decision := "keep"
		if rollback {
			decision = "rollback"
		}
		return os.WriteFile(resultPath, []byte(decision), 0600)
	}}
	cmd.Flags().StringVar(&workingDirectory, "cwd", "", "working directory")
	cmd.Flags().StringVar(&summaryFile, "summary-file", "", "review summary path")
	cmd.Flags().StringVar(&resultPath, "result", "", "review result path")
	cmd.Flags().BoolVar(&snow, "snow", true, "show animated snow")
	return cmd
}

func runConfirmationPopup(agent, command, workingDirectory string, snow bool) (bool, error) {
	if !hasGUI() {
		return false, fmt.Errorf("no graphical terminal session is available")
	}
	executable, err := os.Executable()
	if err != nil {
		return false, fmt.Errorf("locate Tutela executable: %w", err)
	}
	path, cleanup, err := tempResult("tutela-confirm-*.result")
	if err != nil {
		return false, fmt.Errorf("create confirmation result file: %w", err)
	}
	defer cleanup()
	args := []string{"confirm", "--agent", agent, "--command", command, "--cwd", workingDirectory, "--result", path, "--snow=" + strconv.FormatBool(snow)}
	result, err := runTerminalPopup(executable, args, path, []string{"allow", "deny"})
	if err != nil {
		return false, err
	}
	return result == "allow", nil
}

func runReviewPopup(workingDirectory string, lines []string, snow bool) (bool, error) {
	if !hasGUI() {
		return false, fmt.Errorf("no graphical terminal session is available")
	}
	executable, err := os.Executable()
	if err != nil {
		return false, err
	}
	resultPath, cleanupResult, err := tempResult("tutela-review-*.result")
	if err != nil {
		return false, err
	}
	defer cleanupResult()
	summary, err := os.CreateTemp("", "tutela-review-*.json")
	if err != nil {
		return false, err
	}
	summaryPath := summary.Name()
	defer os.Remove(summaryPath)
	if err := json.NewEncoder(summary).Encode(lines); err != nil {
		summary.Close()
		return false, err
	}
	if err := summary.Close(); err != nil {
		return false, err
	}
	args := []string{"review", "--cwd", workingDirectory, "--summary-file", summaryPath, "--result", resultPath, "--snow=" + strconv.FormatBool(snow)}
	result, err := runTerminalPopup(executable, args, resultPath, []string{"keep", "rollback"})
	if err != nil {
		return false, err
	}
	return result == "rollback", nil
}

func tempResult(pattern string) (string, func(), error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", nil, err
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		os.Remove(path)
		return "", nil, err
	}
	return path, func() { _ = os.Remove(path) }, nil
}

func runTerminalPopup(executable string, args []string, resultPath string, valid []string) (string, error) {
	proc, err := startPopup(executable, args)
	if err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- proc.Wait() }()
	doneCh := (<-chan error)(done)
	timer := time.NewTimer(promptTimeout)
	defer timer.Stop()
	for {
		data, readErr := os.ReadFile(resultPath)
		if readErr == nil && containsString(valid, string(data)) {
			return string(data), nil
		}
		select {
		case err := <-doneCh:
			doneCh = nil
			if err != nil {
				return "", fmt.Errorf("confirmation window closed without a decision: %w", err)
			}
			data, readErr = os.ReadFile(resultPath)
			if readErr == nil && containsString(valid, string(data)) {
				return string(data), nil
			}
		case <-timer.C:
			_ = proc.Process.Kill()
			return "", fmt.Errorf("confirmation timed out after 30 seconds")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func containsString(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func startPopup(executable string, args []string) (*exec.Cmd, error) {
	switch runtime.GOOS {
	case "windows":
		if wt, err := exec.LookPath("wt.exe"); err == nil {
			cmd := exec.Command(wt, append([]string{"-w", "_new", "new-tab", "--title", "Tutela command review", "--", executable}, args...)...)
			if err := cmd.Start(); err == nil {
				return cmd, nil
			}
		}
		cmdExe := filepath.Join(os.Getenv("WINDIR"), "System32", "cmd.exe")
		line := "start \"Tutela command review\" /wait " + quoteWindows(executable)
		for _, arg := range args {
			line += " " + quoteWindows(arg)
		}
		cmd := exec.Command(cmdExe, "/c", line)
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("open confirmation console: %w", err)
		}
		return cmd, nil
	case "darwin":
		script := "tell application \"Terminal\" to do script " + appleQuote(shellCommand(executable, args))
		cmd := exec.Command("osascript", "-e", script)
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("open Terminal confirmation window: %w", err)
		}
		return cmd, nil
	default:
		for _, terminal := range []struct {
			name   string
			prefix []string
		}{
			{"x-terminal-emulator", []string{"-e"}}, {"gnome-terminal", []string{"--wait", "--"}},
			{"konsole", []string{"--hold", "-e"}}, {"xterm", []string{"-e"}},
		} {
			path, err := exec.LookPath(terminal.name)
			if err != nil {
				continue
			}
			cmd := exec.Command(path, append(append([]string{}, terminal.prefix...), append([]string{executable}, args...)...)...)
			if err := cmd.Start(); err == nil {
				return cmd, nil
			}
		}
		return nil, fmt.Errorf("no supported terminal emulator is available")
	}
}

func hasGUI() bool {
	switch runtime.GOOS {
	case "windows":
		return os.Getenv("SESSIONNAME") != "Services" && (os.Getenv("WT_SESSION") != "" || os.Getenv("SESSIONNAME") != "")
	case "darwin":
		return os.Getenv("TERM_PROGRAM") != "" || os.Getenv("DISPLAY") != ""
	default:
		return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
	}
}

func quoteWindows(value string) string { return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"` }
func shellCommand(executable string, args []string) string {
	parts := []string{shellQuote(executable)}
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}
func shellQuote(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }
func appleQuote(value string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(value, `\`, `\\`), `"`, `\"`) + `"`
}
