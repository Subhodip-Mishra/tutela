package interceptor

import (
	"encoding/base64"
	"path"
	"regexp"
	"strings"
	"unicode/utf16"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxFirewallNesting  = 6
	minEncodedSecretLen = 8
)

var (
	inlineEnvFilePattern = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `/\\(\[:,=<>@])\.env(?:[._\-*?][A-Za-z0-9._\-*?]*)?(?:$|[\s"'` + "`" + `\)\]:;,<>])`)
	hexDotEscapePattern  = regexp.MustCompile(`(?i)\\x2e|\\u002e|\\056`)
	charDotConcatPattern = regexp.MustCompile(`(?i)(?:chr\(46\)|string\.fromcharcode\(46\))\s*\+\s*['"]`)
	quoteConcatPattern   = regexp.MustCompile(`['"]\s*\+\s*['"]`)
	psEnvCallPattern     = regexp.MustCompile(`(?i)(?:\[(?:system\.)?environment\]::getenvironmentvariables|microsoft\.powershell\.core\\environment::)`)
)

// secretReaders covers POSIX, zsh, PowerShell, and cmd utilities that read,
// search, encode, copy, or move files whose contents could leak secrets.
var secretReaders = map[string]bool{
	"cat": true, "tac": true, "type": true, "get-content": true, "gc": true,
	"more": true, "less": true, "most": true, "pg": true, "head": true, "tail": true,
	"sed": true, "awk": true, "gawk": true, "mawk": true, "nawk": true,
	"grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "ack": true,
	"select-string": true, "sls": true, "find": true, "findstr": true,
	"base64": true, "base32": true, "xxd": true, "hexdump": true, "hd": true, "od": true,
	"strings": true, "format-hex": true, "fhx": true, "certutil": true,
	"cp": true, "copy": true, "xcopy": true, "robocopy": true, "copy-item": true, "cpi": true,
	"mv": true, "move": true, "move-item": true, "mi": true, "ren": true, "rename": true,
	"install": true, "ln": true, "dd": true, "nl": true, "pr": true, "fmt": true,
	"fold": true, "cut": true, "paste": true, "join": true, "comm": true, "diff": true,
	"cmp": true, "fc": true, "comp": true, "sort": true, "uniq": true, "tr": true,
	"rev": true, "wc": true, "tee": true, "bat": true, "batcat": true,
	"jq": true, "yq": true, "tar": true, "zip": true, "gzip": true, "bzip2": true, "xz": true,
	"zcat": true, "bzcat": true, "xzcat": true, "scp": true, "rsync": true,
	"curl": true, "wget": true, "view": true, "vi": true, "vim": true, "nvim": true,
	"nano": true, "emacs": true, "pico": true, "source": true, ".": true,
	"out-string": true, "import-csv": true, "convertfrom-stringdata": true,
	"printenv": true, "env": true,
}

var psEnvDriveCmds = map[string]bool{
	"get-childitem": true, "gci": true, "dir": true, "ls": true,
	"get-item": true, "gi": true, "get-content": true, "gc": true,
	"cat": true, "type": true, "get-variable": true, "gv": true,
}

// ReadsSecretData reports whether an agent shell command attempts to read
// .env* secret files or dump process environment variables across bash, zsh,
// PowerShell, and cmd.
func ReadsSecretData(shell, command string) bool {
	return readsSecretDataDepth(strings.ToLower(strings.TrimSpace(shell)), command, 0)
}

func readsSecretDataDepth(shell, command string, depth int) bool {
	if depth > maxFirewallNesting {
		return true
	}
	command = strings.TrimSpace(command)
	if command == "" {
		return false
	}
	if psEnvCallPattern.MatchString(command) {
		return true
	}
	// Run the bash/zsh AST walker when not explicitly PowerShell or cmd so
	// POSIX quoting, backslashes, redirections, and $(...) are parsed accurately.
	if !isPowerShellName(shell) && !isCmdName(shell) {
		if file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "agent-command"); err == nil {
			if inspectBashAST(shell, file, depth) {
				return true
			}
		}
	}
	// Always run the cross-shell statement/token scanner as well to catch
	// PowerShell/cmd idioms, backtick escapes, and unparseable syntax.
	for _, stmt := range splitShellStatements(shell, command) {
		if inspectCommandArgs(shell, stmt, depth) {
			return true
		}
	}
	return false
}

func inspectBashAST(shell string, file *syntax.File, depth int) bool {
	blocked := false
	syntax.Walk(file, func(node syntax.Node) bool {
		if blocked {
			return false
		}
		switch n := node.(type) {
		case *syntax.Redirect:
			if n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc || n.Op == syntax.WordHdoc {
				return true
			}
			for _, candidate := range expandASTWord(n.Word) {
				if isSecretPathToken(candidate, true) {
					blocked = true
					return false
				}
			}
		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				return true
			}
			variants := make([][]string, len(n.Args))
			primary := make([]string, len(n.Args))
			for i, word := range n.Args {
				expanded := expandASTWord(word)
				variants[i] = expanded
				if len(expanded) > 0 {
					primary[i] = expanded[0]
				}
			}
			if inspectCommandArgs(shell, primary, depth) {
				blocked = true
				return false
			}
			for i, list := range variants {
				isCmd := i == 0
				for _, v := range list {
					if !isCmd && isSecretPathToken(v, secretReaders[normalizeCommandName(primary[0])]) {
						blocked = true
						return false
					}
				}
			}
		}
		return true
	})
	return blocked
}

func expandASTWord(word *syntax.Word) []string {
	if word == nil {
		return nil
	}
	var raw, unescaped strings.Builder
	static := true
	var fragments []string
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			raw.WriteString(p.Value)
			unescaped.WriteString(unescapeBashLit(p.Value))
			fragments = append(fragments, p.Value, unescapeBashLit(p.Value))
		case *syntax.SglQuoted:
			raw.WriteString(p.Value)
			unescaped.WriteString(p.Value)
			fragments = append(fragments, p.Value)
		case *syntax.DblQuoted:
			for _, nested := range p.Parts {
				if lit, ok := nested.(*syntax.Lit); ok {
					raw.WriteString(lit.Value)
					unescaped.WriteString(lit.Value)
					fragments = append(fragments, lit.Value)
				} else {
					static = false
				}
			}
		default:
			static = false
		}
	}
	out := make([]string, 0, 4)
	if static {
		u := unescaped.String()
		r := raw.String()
		out = append(out, u)
		if r != u {
			out = append(out, r)
		}
		return out
	}
	// For dynamic words like $HOME/.env, check literal fragments for .env* paths.
	for _, frag := range fragments {
		if frag != "" {
			out = append(out, frag)
		}
	}
	return out
}

func unescapeBashLit(value string) string {
	if !strings.ContainsRune(value, '\\') {
		return value
	}
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

func inspectCommandArgs(shell string, args []string, depth int) bool {
	if len(args) == 0 {
		return false
	}
	// Unwrap command prefixes (sudo, doas, command, nohup, timeout, etc.).
	for len(args) > 0 {
		base := normalizeCommandName(args[0])
		switch base {
		case "sudo", "doas":
			args = skipPrefixFlags(args[1:], map[string]bool{"-u": true, "-g": true, "-h": true, "-p": true, "-C": true, "-T": true})
		case "nohup", "command", "builtin", "exec", "time":
			args = skipPrefixFlags(args[1:], nil)
		case "nice", "ionice", "stdbuf":
			args = skipPrefixFlags(args[1:], map[string]bool{"-n": true, "-c": true, "-o": true, "-e": true, "-i": true})
		case "timeout":
			args = skipPrefixFlags(args[1:], map[string]bool{"-s": true, "--signal": true, "-k": true, "--kill-after": true})
			if len(args) > 0 {
				args = args[1:]
			}
		case "xargs":
			args = skipPrefixFlags(args[1:], map[string]bool{"-n": true, "-L": true, "-I": true, "-P": true, "-d": true, "-E": true, "-s": true})
		default:
			goto inspected
		}
	}

inspected:
	if len(args) == 0 {
		return false
	}
	base := normalizeCommandName(args[0])

	if base == "printenv" {
		return true
	}
	if base == "env" {
		return inspectEnvCommand(shell, args[1:], depth)
	}
	if base == "export" {
		if len(args) == 1 {
			return true
		}
		for _, arg := range args[1:] {
			clean := stripOuterQuotes(arg)
			if clean == "-p" || clean == "--print" || (strings.HasPrefix(clean, "-") && !strings.Contains(clean, "=") && strings.ContainsRune(clean, 'p')) {
				return true
			}
		}
	}
	if base == "declare" || base == "typeset" {
		if len(args) == 1 {
			return true
		}
		hasPrintOrExport := false
		hasAssign := false
		for _, arg := range args[1:] {
			clean := stripOuterQuotes(arg)
			if strings.HasPrefix(clean, "-") && (strings.ContainsRune(clean, 'p') || strings.ContainsRune(clean, 'x')) {
				hasPrintOrExport = true
			}
			if strings.Contains(clean, "=") {
				hasAssign = true
			}
		}
		if hasPrintOrExport && !hasAssign {
			return true
		}
	}
	if base == "set" {
		if isCmdName(shell) {
			hasAssign := false
			for _, arg := range args[1:] {
				clean := stripOuterQuotes(arg)
				if strings.Contains(clean, "=") || strings.HasPrefix(clean, "/") {
					hasAssign = true
					break
				}
			}
			if !hasAssign {
				return true
			}
		} else if len(args) == 1 {
			return true
		}
	}
	if psEnvDriveCmds[base] {
		for _, arg := range args[1:] {
			if isPSEnvDriveArg(arg) {
				return true
			}
		}
	}
	if isNestedShellCommand(shell, base, args[1:], depth) {
		return true
	}
	if isInlineCodeSecretRead(base, args[1:]) {
		return true
	}

	isReader := secretReaders[base]
	for i, arg := range args {
		if i == 0 && len(args) > 1 && isReader {
			continue
		}
		if isSecretPathToken(arg, isReader) {
			return true
		}
	}
	return false
}

func skipPrefixFlags(args []string, valueFlags map[string]bool) []string {
	for len(args) > 0 {
		arg := stripOuterQuotes(args[0])
		if arg == "--" {
			return args[1:]
		}
		if !strings.HasPrefix(arg, "-") {
			return args
		}
		args = args[1:]
		if valueFlags != nil && valueFlags[arg] && len(args) > 0 {
			args = args[1:]
		}
	}
	return args
}

func inspectEnvCommand(shell string, args []string, depth int) bool {
	i := 0
	for i < len(args) {
		arg := stripOuterQuotes(args[i])
		if arg == "--" {
			i++
			break
		}
		if arg == "-u" || arg == "--unset" || arg == "-C" || arg == "--chdir" {
			i += 2
			continue
		}
		if arg == "-S" || arg == "--split-string" {
			if i+1 < len(args) && readsSecretDataDepth(shell, stripOuterQuotes(args[i+1]), depth+1) {
				return true
			}
			i += 2
			continue
		}
		if strings.HasPrefix(arg, "--split-string=") {
			if readsSecretDataDepth(shell, stripOuterQuotes(strings.TrimPrefix(arg, "--split-string=")), depth+1) {
				return true
			}
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			i++
			continue
		}
		if strings.Contains(arg, "=") {
			if isSecretPathToken(arg, false) {
				return true
			}
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return true
	}
	return inspectCommandArgs(shell, args[i:], depth+1)
}

func isNestedShellCommand(parentShell, base string, args []string, depth int) bool {
	switch base {
	case "bash", "sh", "zsh", "dash", "ksh", "fish", "ash":
		for i := 0; i < len(args); i++ {
			flag := stripOuterQuotes(args[i])
			if flag == "--command" || (strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.ContainsRune(flag, 'c')) {
				if i+1 < len(args) {
					return readsSecretDataDepth(base, unescapeDoubleQuotedArg(args[i+1]), depth+1)
				}
			}
		}
	case "cmd":
		for i := 0; i < len(args); i++ {
			flag := strings.ToLower(stripOuterQuotes(args[i]))
			if flag == "/c" || flag == "/k" || flag == "-c" {
				if i+1 < len(args) {
					return readsSecretDataDepth("cmd", joinArgs(args[i+1:]), depth+1)
				}
			}
			if strings.HasPrefix(flag, "/c") && len(flag) > 2 {
				rest := unescapeDoubleQuotedArg(args[i][2:])
				if i+1 < len(args) {
					rest += " " + joinArgs(args[i+1:])
				}
				return readsSecretDataDepth("cmd", rest, depth+1)
			}
		}
	case "powershell", "pwsh":
		for i := 0; i < len(args); i++ {
			flag := strings.ToLower(stripOuterQuotes(args[i]))
			if flag == "-command" || flag == "-c" || flag == "-cmd" {
				if i+1 < len(args) {
					return readsSecretDataDepth("powershell", joinArgs(args[i+1:]), depth+1)
				}
			}
			if flag == "-encodedcommand" || flag == "-enc" || flag == "-e" {
				if i+1 < len(args) {
					if decoded, ok := decodeUTF16LEBase64(stripOuterQuotes(args[i+1])); ok {
						return readsSecretDataDepth("powershell", decoded, depth+1)
					}
				}
			}
		}
		// PowerShell also accepts a positional command when no -File/-Command is passed.
		for i := 0; i < len(args); i++ {
			flag := strings.ToLower(stripOuterQuotes(args[i]))
			if flag == "-file" || flag == "-f" {
				return false
			}
			if strings.HasPrefix(flag, "-") {
				continue
			}
			return readsSecretDataDepth("powershell", joinArgs(args[i:]), depth+1)
		}
	}
	_ = parentShell
	return false
}

func joinArgs(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = unescapeDoubleQuotedArg(a)
	}
	return strings.Join(parts, " ")
}

func unescapeDoubleQuotedArg(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		inner := trimmed[1 : len(trimmed)-1]
		inner = strings.ReplaceAll(inner, `\"`, `"`)
		return inner
	}
	return stripOuterQuotes(trimmed)
}

func decodeUTF16LEBase64(encoded string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(raw) < 2 || len(raw)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(raw)/2)
	for i := 0; i < len(units); i++ {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(units)), true
}

func isInlineCodeSecretRead(base string, args []string) bool {
	isPython := base == "py" || strings.HasPrefix(base, "python")
	isNode := base == "node" || base == "nodejs" || base == "deno" || base == "bun"
	isRuby := base == "ruby"
	isPerl := base == "perl"
	isPHP := base == "php"
	if !isPython && !isNode && !isRuby && !isPerl && !isPHP {
		return false
	}
	for i := 0; i < len(args); i++ {
		arg := stripOuterQuotes(args[i])
		var code string
		hasCode := false
		switch {
		case isPython && (arg == "-c" || (strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.HasSuffix(arg, "c")) || (strings.HasPrefix(arg, "-c") && len(arg) > 2)):
			if (arg == "-c" || strings.HasSuffix(arg, "c")) && i+1 < len(args) {
				code = stripOuterQuotes(args[i+1])
				hasCode = true
			} else if strings.HasPrefix(arg, "-c") && len(arg) > 2 {
				code = arg[2:]
				hasCode = true
			}
		case isNode && (arg == "-e" || arg == "--eval" || arg == "-p" || arg == "--print" || ((base == "deno" || base == "bun") && arg == "eval")):
			if i+1 < len(args) {
				code = stripOuterQuotes(args[i+1])
				hasCode = true
			}
		case isNode && (strings.HasPrefix(arg, "--eval=") || strings.HasPrefix(arg, "--print=")):
			_, code, _ = strings.Cut(arg, "=")
			hasCode = true
		case isRuby && (arg == "-e" || strings.HasPrefix(arg, "-e") && len(arg) > 2):
			if arg == "-e" && i+1 < len(args) {
				code = stripOuterQuotes(args[i+1])
				hasCode = true
			} else if len(arg) > 2 {
				code = arg[2:]
				hasCode = true
			}
		case isPerl && strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && (strings.ContainsRune(arg, 'e') || strings.ContainsRune(arg, 'E')):
			if i+1 < len(args) {
				code = stripOuterQuotes(args[i+1])
				hasCode = true
			}
		case isPHP && (arg == "-r" || strings.HasPrefix(arg, "-r") && len(arg) > 2):
			if arg == "-r" && i+1 < len(args) {
				code = stripOuterQuotes(args[i+1])
				hasCode = true
			} else if len(arg) > 2 {
				code = arg[2:]
				hasCode = true
			}
		}
		if hasCode && inlineCodeReferencesEnvFile(code) {
			return true
		}
	}
	return false
}

func inlineCodeReferencesEnvFile(code string) bool {
	if inlineEnvFilePattern.MatchString(code) {
		return true
	}
	normalized := hexDotEscapePattern.ReplaceAllString(code, ".")
	normalized = charDotConcatPattern.ReplaceAllString(normalized, "'.")
	normalized = quoteConcatPattern.ReplaceAllString(normalized, "")
	normalized = strings.ReplaceAll(normalized, `''`, "")
	normalized = strings.ReplaceAll(normalized, `""`, "")
	return inlineEnvFilePattern.MatchString(normalized)
}

func isPSEnvDriveArg(arg string) bool {
	clean := strings.TrimSpace(collapseTokenQuotes(arg))
	lower := strings.ToLower(clean)
	if strings.Contains(lower, "environment::") {
		return true
	}
	if _, rhs, ok := strings.Cut(lower, ":"); ok && (strings.HasPrefix(lower, "-path:") || strings.HasPrefix(lower, "-literalpath:")) {
		lower = strings.TrimSpace(rhs)
	} else if _, rhs, ok := strings.Cut(lower, "="); ok && (strings.HasPrefix(lower, "-path=") || strings.HasPrefix(lower, "-literalpath=")) {
		lower = strings.TrimSpace(rhs)
	}
	lower = collapseTokenQuotes(lower)
	return lower == "env:" || strings.HasPrefix(lower, "env:/") || strings.HasPrefix(lower, "env:\\") ||
		(strings.HasPrefix(lower, "env:") && len(lower) > 4)
}

func isSecretPathToken(raw string, readerCmd bool) bool {
	if isNormalizedSecretPath(raw, readerCmd) {
		return true
	}
	if _, rhs, ok := strings.Cut(raw, "="); ok && rhs != "" {
		if isNormalizedSecretPath(rhs, readerCmd) {
			return true
		}
	}
	if strings.HasPrefix(raw, "@") && len(raw) > 1 {
		if isNormalizedSecretPath(raw[1:], readerCmd) {
			return true
		}
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "file://") {
		if isNormalizedSecretPath(raw[len("file://"):], readerCmd) {
			return true
		}
	}
	for _, prefix := range []string{"<", "0<", "1<", "-f", "-i"} {
		if strings.HasPrefix(lower, prefix) && len(raw) > len(prefix) {
			if isNormalizedSecretPath(raw[len(prefix):], readerCmd) {
				return true
			}
		}
	}
	return false
}

func isNormalizedSecretPath(token string, readerCmd bool) bool {
	trimmed := strings.Trim(token, "\"'`()[]{}:,<>")
	if trimmed == "" {
		return false
	}
	collapsed := collapseTokenQuotes(trimmed)
	candidates := []string{collapsed}
	if unescaped := unescapeToken(collapsed); unescaped != collapsed {
		candidates = append(candidates, unescaped)
	}
	if unescCollapsed := collapseTokenQuotes(unescapeToken(trimmed)); unescCollapsed != collapsed {
		candidates = append(candidates, unescCollapsed)
	}
	for _, candidate := range candidates {
		slash := strings.ReplaceAll(candidate, "\\", "/")
		cleaned := path.Clean(slash)
		base := strings.ToLower(path.Base(cleaned))
		if isEnvFileName(base) {
			return true
		}
		if base == "id_rsa" || base == "id_ed25519" ||
			strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") {
			return true
		}
		// Match secret/credential/token filenames when used with a file reader
		// or as an explicit path/file-with-extension, avoiding false positives on
		// git commit messages or test filter names.
		if !strings.ContainsAny(base, " \t") && !strings.HasPrefix(trimmed, "-") {
			if strings.Contains(base, "secret") || strings.Contains(base, "credential") || strings.Contains(base, "token") {
				if readerCmd || strings.Contains(slash, "/") || path.Ext(base) != "" {
					return true
				}
			}
		}
	}
	return false
}

func isEnvFileName(base string) bool {
	return base == ".env" ||
		strings.HasPrefix(base, ".env.") ||
		strings.HasPrefix(base, ".env-") ||
		strings.HasPrefix(base, ".env_") ||
		strings.HasPrefix(base, ".env*") ||
		base == ".env?"
}

func collapseTokenQuotes(s string) string {
	if !strings.ContainsAny(s, "\"'`") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	var quote rune
	for _, r := range s {
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
			continue
		}
		if r == '\'' || r == '"' || r == '`' {
			quote = r
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func unescapeToken(s string) string {
	if !strings.ContainsAny(s, "\\`") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if (s[i] == '\\' || s[i] == '`') && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func stripOuterQuotes(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func normalizeCommandName(raw string) string {
	s := strings.TrimSpace(collapseTokenQuotes(raw))
	s = strings.ReplaceAll(s, "\\", "/")
	s = strings.ToLower(path.Base(s))
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		s = strings.TrimSuffix(s, ext)
	}
	return s
}

func isPowerShellName(shell string) bool {
	return shell == "powershell" || shell == "pwsh" || shell == "powershell.exe" || shell == "pwsh.exe"
}

func isCmdName(shell string) bool {
	return shell == "cmd" || shell == "cmd.exe"
}

// splitShellStatements splits a command line across bash, zsh, PowerShell,
// and cmd separators while preserving quoted arguments intact.
func splitShellStatements(shell, command string) [][]string {
	var statements [][]string
	var current []string
	var tok strings.Builder
	var quote rune
	ps := isPowerShellName(shell)

	flushTok := func() {
		if tok.Len() > 0 {
			current = append(current, tok.String())
			tok.Reset()
		}
	}
	flushStmt := func() {
		flushTok()
		if len(current) > 0 {
			statements = append(statements, current)
			current = nil
		}
	}

	for i := 0; i < len(command); i++ {
		ch := command[i]
		if quote != 0 {
			if rune(ch) == quote {
				quote = 0
				tok.WriteByte(ch)
				continue
			}
			if (quote == '"' && ch == '\\' && !ps || ps && ch == '`') && i+1 < len(command) {
				tok.WriteByte(ch)
				i++
				tok.WriteByte(command[i])
				continue
			}
			tok.WriteByte(ch)
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = rune(ch)
			tok.WriteByte(ch)
			continue
		}
		if ps && ch == '`' && i+1 < len(command) {
			tok.WriteByte(ch)
			i++
			tok.WriteByte(command[i])
			continue
		}
		if !ps && ch == '`' {
			flushStmt()
			continue
		}
		switch ch {
		case ' ', '\t':
			flushTok()
		case '\r', '\n', ';', '|', '&', '(', ')', '{', '}':
			flushStmt()
		case '<', '>':
			flushTok()
		default:
			tok.WriteByte(ch)
		}
	}
	flushStmt()
	return statements
}
