package interceptor

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/subhodip/tutela/internal/proxy"
)

var (
	assignmentSecret = regexp.MustCompile(`(?i)\b(password|passwd|secret(?:[_-]?key)?|token|api[_-]?key|authorization|credential|access[_-]?key)\b(\s*[:=]\s*|\s+)(?:"[^"]*"|'[^']*'|[^\s,;]+)`)
	urlPassword      = regexp.MustCompile(`(://[^:/@\s]+:)[^@\s]+(@)`)
	bearerSecret     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*`)
	protectedState   = regexp.MustCompile("(?i)(^|[\\s\"'=(:,\\\\/])(?:(?:~|%userprofile%|%home%|\\$home|\\$\\{home\\}|\\$env:(?:userprofile|home))[\\\\/]\\.(?:tutela|safeguard)|\\.(?:tutela|safeguard))(?:[\\\\/][^\\s\"',;)]*|$|[\\s\"',;)])")
)

func TargetsTutelaState(command string) bool {
	return protectedState.MatchString(command)
}

func DestructiveCommand(args []string) (bool, string) {
	if TargetsTutelaState(strings.Join(args, " ")) {
		return true, "Tutela state protection"
	}
	for len(args) > 1 {
		name := strings.ToLower(filepath.Base(args[0]))
		name = strings.TrimSuffix(name, filepath.Ext(name))
		switch name {
		case "sudo", "doas":
			args = args[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "-") {
				option := args[0]
				args = args[1:]
				if (option == "-u" || option == "-g" || option == "-h" || option == "-p" || option == "-C" || option == "-T") && len(args) > 0 {
					args = args[1:]
				}
			}
		case "nohup", "command":
			args = args[1:]
		case "timeout":
			args = args[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "-") {
				option := args[0]
				args = args[1:]
				if (option == "-s" || option == "--signal" || option == "-k" || option == "--kill-after") && len(args) > 0 {
					args = args[1:]
				}
			}
			if len(args) > 0 {
				args = args[1:]
			}
		case "cmd":
			for i, arg := range args[1:] {
				if strings.EqualFold(arg, "/c") && i+2 < len(args) {
					args = args[i+2:]
					break
				}
			}
		case "env":
			args = args[1:]
			for len(args) > 0 && (strings.HasPrefix(args[0], "-") || strings.Contains(args[0], "=")) {
				args = args[1:]
			}
		default:
			goto classify
		}
	}

classify:
	if len(args) == 0 {
		return false, ""
	}
	name := strings.ToLower(filepath.Base(args[0]))
	name = strings.TrimSuffix(name, filepath.Ext(name))
	words := make([]string, 0, len(args))
	for _, arg := range args[1:] {
		words = append(words, strings.ToLower(arg))
	}
	joined := strings.Join(words, " ")
	has := func(values ...string) bool {
		for _, word := range words {
			for _, value := range values {
				if word == value {
					return true
				}
			}
		}
		return false
	}
	switch name {
	case "rm", "rmdir", "del", "erase":
		return true, "file deletion"
	case "remove-item", "clear-content":
		return true, "PowerShell file or content deletion"
	case "powershell", "pwsh":
		if powerShellDestructive.MatchString(strings.Join(args[1:], " ")) {
			return true, "PowerShell file or content deletion"
		}
	case "git":
		if len(words) >= 2 && words[0] == "reset" && has("--hard") {
			return true, "git reset --hard"
		}
		if len(words) >= 2 && words[0] == "checkout" && has("--") {
			return true, "git checkout discarded changes"
		}
		if len(words) >= 2 && words[0] == "restore" && !has("--staged") {
			return true, "git restore discarded changes"
		}
		if len(words) >= 1 && words[0] == "clean" {
			return true, "git clean"
		}
	case "npm", "yarn", "pnpm":
		if len(words) > 0 && (words[0] == "clean" || len(words) >= 2 && words[0] == "run" && words[1] == "clean") {
			return true, "package cleanup script"
		}
	case "make", "gmake":
		if has("clean") {
			return true, "build cleanup target"
		}
	case "prisma":
		if len(words) >= 2 && words[0] == "migrate" && words[1] == "reset" {
			return true, "database migration reset"
		}
	case "docker", "podman":
		if len(words) >= 2 && ((words[0] == "volume" && words[1] == "rm") ||
			(words[0] == "system" && words[1] == "prune") ||
			(words[0] == "container" && words[1] == "prune") ||
			(words[0] == "rm" || words[0] == "rmi")) {
			return true, "container or volume deletion"
		}
		if len(words) >= 2 && words[0] == "compose" && (words[1] == "down" || words[1] == "rm") {
			return true, "container or volume deletion"
		}
	case "kubectl":
		if has("delete") {
			return true, "Kubernetes resource deletion"
		}
	case "terraform", "tofu":
		if has("destroy") {
			return true, "infrastructure destruction"
		}
	case "psql":
		if has("-c", "--command") {
			for _, arg := range args[1:] {
				if arg == "" {
					return true, "SQL command with dynamic contents"
				}
			}
		}
	}
	for _, arg := range args {
		if proxy.IsDestructiveSQL(strings.TrimSpace(arg)) {
			return true, "destructive SQL statement"
		}
	}
	if strings.Contains(joined, " --force") && has("push", "branch", "volume") {
		return true, "forced state-changing operation"
	}
	return false, ""
}

func ScriptRunnerCommand(args []string) bool {
	if len(args) < 2 {
		return false
	}
	name := strings.ToLower(filepath.Base(args[0]))
	name = strings.TrimSuffix(name, filepath.Ext(name))
	switch name {
	case "node", "python", "python3", "bash", "sh", "pwsh":
	default:
		return false
	}
	for i := 1; i < len(args); i++ {
		arg := strings.Trim(args[i], "\"'`")
		if arg == "-e" || arg == "-c" || strings.EqualFold(arg, "-Command") {
			return false
		}
		if arg == "-File" && i+1 < len(args) {
			i++
			arg = args[i]
		}
		if strings.HasPrefix(arg, "-") || strings.Contains(arg, "://") {
			continue
		}
		ext := strings.ToLower(filepath.Ext(arg))
		switch ext {
		case ".js", ".cjs", ".mjs", ".py", ".sh", ".bash", ".ps1":
			return true
		}
	}
	return false
}

func Redact(value string) string {
	value = bearerSecret.ReplaceAllString(value, "Bearer [REDACTED]")
	value = assignmentSecret.ReplaceAllString(value, "$1$2[REDACTED]")
	return urlPassword.ReplaceAllString(value, "$1[REDACTED]$2")
}
