package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

var hookConfigPaths = map[string]string{
	"claude": ".claude/settings.json",
	"cursor": ".cursor/hooks.json",
	"codex":  ".codex/hooks.json",
}

func newHookManagementCommand(opts *options, action string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   action + " claude|cursor|codex",
		Short: strings.Title(action) + " a Tutela agent hook without replacing existing settings",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			agent := strings.ToLower(args[0])
			relative, ok := hookConfigPaths[agent]
			if !ok {
				return errors.New("agent must be claude, cursor, or codex")
			}
			project, err := projectPath(opts)
			if err != nil {
				return err
			}
			path := filepath.Join(project, filepath.FromSlash(relative))
			switch action {
			case "install":
				return installAgentHook(cmd, path, agent)
			case "uninstall":
				return uninstallAgentHook(cmd, path, agent)
			case "status":
				installed, err := agentHookInstalled(path, agent)
				if err != nil {
					return err
				}
				if installed {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s hook is installed in %s\n", agent, path)
				} else {
					_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s hook is not installed (%s)\n", agent, path)
				}
				return err
			default:
				return fmt.Errorf("unknown hook action %q", action)
			}
		},
	}
	return cmd
}

func installAgentHook(cmd *cobra.Command, path, agent string) error {
	root, err := readHookConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		root = make(map[string]any)
		err = nil
	}
	if err != nil {
		return err
	}
	if _, _, err := hookItems(root, agent); err != nil {
		return fmt.Errorf("merge agent hook config: %w", err)
	}
	added := false
	for _, registration := range hookRegistrations(agent) {
		hooks, items, err := hookItemsAt(root, registration.event)
		if err != nil {
			return fmt.Errorf("merge agent hook config: %w", err)
		}
		filtered := make([]any, 0, len(items)+1)
		legacy := strings.Replace(registration.command, "tutela hook", "safeguard hook", 1)
		for _, item := range items {
			if !containsCommand(item, legacy) {
				filtered = append(filtered, item)
			}
		}
		if containsCommand(filtered, registration.command) {
			if len(filtered) != len(items) {
				hooks[registration.event] = filtered
				root["hooks"] = hooks
				added = true
			}
			continue
		}
		hooks[registration.event] = append(filtered, registration.entry)
		root["hooks"] = hooks
		added = true
	}
	if !added {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s hook is already installed in %s\n", agent, path)
		return err
	}
	if agent == "cursor" {
		if _, exists := root["version"]; !exists {
			root["version"] = 1
		}
	}
	if err := writeHookConfig(path, root); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed %s hook in %s\n", agent, path)
	return err
}

func uninstallAgentHook(cmd *cobra.Command, path, agent string) error {
	root, err := readHookConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		_, writeErr := fmt.Fprintf(cmd.OutOrStdout(), "%s hook is not installed\n", agent)
		return writeErr
	}
	if err != nil {
		return err
	}
	if _, _, err := hookItems(root, agent); err != nil {
		return fmt.Errorf("read agent hook config: %w", err)
	}
	removed := false
	for _, registration := range hookRegistrations(agent) {
		hooks, items, err := hookItemsAt(root, registration.event)
		if err != nil {
			return fmt.Errorf("read agent hook config: %w", err)
		}
		filtered := make([]any, 0, len(items))
		legacy := strings.Replace(registration.command, "tutela hook", "safeguard hook", 1)
		for _, item := range items {
			if !containsCommand(item, registration.command) && !containsCommand(item, legacy) {
				filtered = append(filtered, item)
			}
		}
		if len(filtered) == len(items) {
			continue
		}
		removed = true
		if len(filtered) == 0 {
			delete(hooks, registration.event)
		} else {
			hooks[registration.event] = filtered
		}
		root["hooks"] = hooks
	}
	if !removed {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s hook is not installed\n", agent)
		return err
	}
	if err := writeHookConfig(path, root); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Uninstalled %s hook from %s\n", agent, path)
	return err
}

func agentHookInstalled(path, agent string) (bool, error) {
	root, err := readHookConfig(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, items, err := hookItems(root, agent)
	if err != nil {
		return false, fmt.Errorf("read agent hook config: %w", err)
	}
	if containsCommand(items, "tutela hook "+agent) || containsCommand(items, "safeguard hook "+agent) {
		return true, nil
	}
	_, postItems, err := hookItemsAt(root, postHookEvent(agent))
	if err != nil {
		return false, fmt.Errorf("read agent hook config: %w", err)
	}
	if containsCommand(postItems, "tutela hook post "+agent) || containsCommand(postItems, "safeguard hook post "+agent) {
		return true, nil
	}
	return false, nil
}

type hookRegistration struct {
	event, command string
	entry          map[string]any
}

func hookRegistrations(agent string) []hookRegistration {
	return []hookRegistration{{hookEvent(agent), "tutela hook " + agent, hookEntry(agent)}, {postHookEvent(agent), "tutela hook post " + agent, hookPostEntry(agent)}}
}

func postHookEvent(agent string) string {
	if agent == "cursor" {
		return "afterShellExecution"
	}
	return "PostToolUse"
}

func hookPostEntry(agent string) map[string]any {
	command := "tutela hook post " + agent
	if agent == "cursor" {
		return map[string]any{"command": command, "matcher": `(?i)(npm\s+run\s+clean|yarn\s+clean|pnpm\s+clean|make\s+clean|prisma\s+migrate\s+reset|git\s+clean|\brm\b|\bRemove-Item\b)`, "failClosed": true}
	}
	return map[string]any{"matcher": "Bash|PowerShell", "hooks": []any{map[string]any{"type": "command", "command": command}}}
}

func hookEvent(agent string) string {
	if agent == "cursor" {
		return "beforeShellExecution"
	}
	return "PreToolUse"
}

func hookEntry(agent string) map[string]any {
	switch agent {
	case "claude":
		return map[string]any{
			"matcher": "Bash|PowerShell",
			"hooks":   []any{map[string]any{"type": "command", "command": "tutela hook claude"}},
		}
	case "cursor":
		return map[string]any{
			"command":    "tutela hook cursor",
			"matcher":    `(?i)(\.(tutela|safeguard)|\.env|\bprintenv\b|\bexport\s+-p\b|\benv\b|env:|\brm\b|\brmdir\b|\bdel\b|\berase\b|\bRemove-Item\b|\bClear-Content\b|\b(npm\s+run\s+clean|yarn\s+clean|pnpm\s+clean|make\s+clean|prisma\s+migrate\s+reset)\b|\bgit\s+(reset|clean|checkout|restore)\b|\bdocker\s+(rm|rmi|volume\s+rm|.*\sprune|compose\s+(down|rm))\b|\bkubectl\s+.*\bdelete\b|\b(terraform|tofu)\s+.*\bdestroy\b|\bpsql\b.*(-c|--command)\b|\b(DROP|DELETE|TRUNCATE|ALTER)\b)`,
			"failClosed": true,
		}
	default:
		return map[string]any{
			"matcher": "Bash",
			"hooks":   []any{map[string]any{"type": "command", "command": "tutela hook codex", "timeout": 600}},
		}
	}
}

func readHookConfig(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("parse agent hook config %s: %w", path, err)
	}
	if root == nil {
		return nil, fmt.Errorf("agent hook config %s must contain a JSON object", path)
	}
	return root, nil
}

func writeHookConfig(path string, root map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create agent config directory: %w", err)
	}
	mode := os.FileMode(0600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect agent hook config: %w", err)
	}
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return fmt.Errorf("encode agent hook config: %w", err)
	}
	data = append(data, '\n')
	temp, err := os.CreateTemp(filepath.Dir(path), ".tutela-hook-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary agent config: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return fmt.Errorf("set agent config permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return fmt.Errorf("write agent hook config: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close agent hook config: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("replace agent hook config: %w", err)
	}
	return nil
}

func hookItems(root map[string]any, agent string) (map[string]any, []any, error) {
	return hookItemsAt(root, hookEvent(agent))
}

func hookItemsAt(root map[string]any, event string) (map[string]any, []any, error) {
	rawHooks, exists := root["hooks"]
	hooks := make(map[string]any)
	if exists {
		var ok bool
		hooks, ok = rawHooks.(map[string]any)
		if !ok {
			return nil, nil, errors.New("hooks setting must be a JSON object")
		}
	}
	rawItems, exists := hooks[event]
	if !exists {
		return hooks, nil, nil
	}
	items, ok := rawItems.([]any)
	if !ok {
		return nil, nil, fmt.Errorf("%s hook setting must be a JSON array", event)
	}
	return hooks, items, nil
}

func containsCommand(value any, command string) bool {
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			if key == "command" && child == command {
				return true
			}
			if containsCommand(child, command) {
				return true
			}
		}
	case []any:
		for _, child := range value {
			if containsCommand(child, command) {
				return true
			}
		}
	}
	return false
}
