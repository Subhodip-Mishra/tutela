package interceptor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"mvdan.cc/sh/v3/syntax"
)

const blastBudget = 35 * time.Millisecond

type BlastReport struct {
	Operation      string
	EstimatedFiles int
	Targets        []string
	Summary        string
}

var tfResourcePattern = regexp.MustCompile(`(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"`)

// AnalyzeCommandBlastRadius computes a fast (<50ms) impact summary for high-risk
// file/infrastructure commands (rm, git reset --hard, git clean, terraform destroy, etc.).
func AnalyzeCommandBlastRadius(project, shell, command string) *BlastReport {
	deadline := time.Now().Add(blastBudget)
	calls := extractBlastCalls(shell, command)
	for _, args := range calls {
		if report := analyzeSingleCommandBlast(project, args, deadline); report != nil {
			return report
		}
	}
	return nil
}

func extractBlastCalls(shell, command string) [][]string {
	var calls [][]string
	if !isPowerShellName(shell) && !isCmdName(shell) {
		if file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "blast"); err == nil {
			syntax.Walk(file, func(node syntax.Node) bool {
				call, ok := node.(*syntax.CallExpr)
				if !ok || len(call.Args) == 0 {
					return true
				}
				args := make([]string, 0, len(call.Args))
				for _, w := range call.Args {
					if lit, ok := staticWord(w); ok {
						args = append(args, lit)
					} else if expanded := expandASTWord(w); len(expanded) > 0 {
						args = append(args, expanded[0])
					}
				}
				if len(args) > 0 {
					calls = append(calls, args)
				}
				return true
			})
			if len(calls) > 0 {
				return calls
			}
		}
	}
	for _, stmt := range splitShellStatements(shell, command) {
		cleaned := make([]string, len(stmt))
		for i, tok := range stmt {
			cleaned[i] = stripOuterQuotes(tok)
		}
		calls = append(calls, cleaned)
	}
	return calls
}

func analyzeSingleCommandBlast(project string, args []string, deadline time.Time) *BlastReport {
	if len(args) == 0 {
		return nil
	}
	// Strip command wrappers such as sudo/nohup/env.
	for len(args) > 1 {
		base := normalizeCommandName(args[0])
		switch base {
		case "sudo", "doas", "nohup", "command", "env":
			args = skipPrefixFlags(args[1:], nil)
		default:
			goto classified
		}
	}
classified:
	if len(args) == 0 {
		return nil
	}
	base := normalizeCommandName(args[0])

	// Handle nested shell invocations such as `bash -c "rm -rf ./dist"`.
	if base == "bash" || base == "sh" || base == "zsh" || base == "dash" {
		for i := 1; i+1 < len(args); i++ {
			if strings.HasPrefix(args[i], "-") && strings.ContainsRune(args[i], 'c') {
				return AnalyzeCommandBlastRadius(project, base, args[i+1])
			}
		}
	}

	switch base {
	case "rm", "rmdir", "del", "erase", "remove-item", "clear-content":
		return analyzeRemoveBlast(project, base, args[1:], deadline)
	case "git":
		if len(args) >= 2 && strings.EqualFold(args[1], "reset") && hasFlag(args[2:], "--hard") {
			return analyzeGitResetHardBlast(project, deadline)
		}
		if len(args) >= 2 && strings.EqualFold(args[1], "clean") {
			return analyzeGitCleanBlast(project, args[2:], deadline)
		}
	case "terraform", "tofu":
		if hasFlag(args[1:], "destroy") {
			return analyzeTerraformDestroyBlast(project, base, deadline)
		}
	case "psql":
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "-c" || args[i] == "--command" {
				return AnalyzeSQLBlastRadius(args[i+1])
			}
		}
	}
	return nil
}

func analyzeRemoveBlast(project, op string, rawArgs []string, deadline time.Time) *BlastReport {
	var targets []string
	skipNext := false
	for _, a := range rawArgs {
		if skipNext {
			skipNext = false
			continue
		}
		lower := strings.ToLower(a)
		if lower == "-path" || lower == "-literalpath" || lower == "-filter" {
			skipNext = false
			continue
		}
		if strings.HasPrefix(a, "-") || (strings.HasPrefix(a, "/") && len(a) <= 3 && !strings.Contains(a[1:], "/")) {
			continue
		}
		targets = append(targets, a)
	}
	totalFiles := 0
	capped := false
	for _, t := range targets {
		if time.Now().After(deadline) {
			capped = true
			break
		}
		resolved := t
		if project != "" && !filepath.IsAbs(t) {
			resolved = filepath.Join(project, filepath.FromSlash(t))
		}
		info, err := os.Lstat(resolved)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			totalFiles++
			continue
		}
		_ = filepath.WalkDir(resolved, func(_ string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if time.Now().After(deadline) || totalFiles >= 2000 {
				capped = true
				return filepath.SkipAll
			}
			if !d.IsDir() {
				totalFiles++
			}
			return nil
		})
	}

	displayTargets := capTargets(targets, 4)
	countLabel := fmt.Sprintf("%d file(s)", totalFiles)
	if capped {
		countLabel = fmt.Sprintf("%d+ file(s)", totalFiles)
	}
	if totalFiles == 0 && len(displayTargets) > 0 {
		countLabel = fmt.Sprintf("%d target(s)", len(displayTargets))
	}
	summary := fmt.Sprintf("%s affects %s", op, countLabel)
	if len(displayTargets) > 0 {
		summary += " [" + strings.Join(displayTargets, ", ") + "]"
	}
	return &BlastReport{
		Operation:      op,
		EstimatedFiles: totalFiles,
		Targets:        displayTargets,
		Summary:        summary,
	}
}

func analyzeGitResetHardBlast(project string, deadline time.Time) *BlastReport {
	targets, count := gitStatusTargets(project, deadline)
	summary := "git reset --hard overwrites tracked working-tree changes"
	if count > 0 {
		summary = fmt.Sprintf("git reset --hard resets %d modified file(s) [%s]", count, strings.Join(capTargets(targets, 4), ", "))
	}
	return &BlastReport{
		Operation:      "git reset --hard",
		EstimatedFiles: count,
		Targets:        capTargets(targets, 4),
		Summary:        summary,
	}
}

func analyzeGitCleanBlast(project string, rawArgs []string, deadline time.Time) *BlastReport {
	targets, count := gitCleanPreview(project, rawArgs, deadline)
	summary := "git clean deletes untracked workspace files"
	if count > 0 {
		summary = fmt.Sprintf("git clean removes %d untracked path(s) [%s]", count, strings.Join(capTargets(targets, 4), ", "))
	}
	return &BlastReport{
		Operation:      "git clean",
		EstimatedFiles: count,
		Targets:        capTargets(targets, 4),
		Summary:        summary,
	}
}

func gitStatusTargets(project string, deadline time.Time) ([]string, int) {
	if project == "" {
		return nil, 0
	}
	remaining := time.Until(deadline)
	if remaining <= 2*time.Millisecond {
		return nil, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", project, "status", "--porcelain").Output()
	if err != nil {
		return nil, 0
	}
	var targets []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if len(line) < 4 {
			continue
		}
		path := strings.TrimSpace(line[3:])
		if path != "" {
			targets = append(targets, path)
		}
	}
	return targets, len(targets)
}

func gitCleanPreview(project string, rawArgs []string, deadline time.Time) ([]string, int) {
	if project == "" {
		return nil, 0
	}
	remaining := time.Until(deadline)
	if remaining <= 2*time.Millisecond {
		return nil, 0
	}
	gitArgs := []string{"-C", project, "clean", "-dn"}
	for _, a := range rawArgs {
		if strings.HasPrefix(a, "-") && strings.ContainsRune(a, 'x') {
			gitArgs = append(gitArgs, "-x")
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), remaining)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", gitArgs...).Output()
	if err != nil {
		return nil, 0
	}
	var targets []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Would remove ") {
			targets = append(targets, strings.TrimSpace(strings.TrimPrefix(line, "Would remove ")))
		}
	}
	return targets, len(targets)
}

func analyzeTerraformDestroyBlast(project, tool string, deadline time.Time) *BlastReport {
	var targets []string
	if project != "" && time.Now().Before(deadline) {
		statePath := filepath.Join(project, "terraform.tfstate")
		if info, err := os.Stat(statePath); err == nil && info.Size() <= 2<<20 {
			if raw, err := os.ReadFile(statePath); err == nil {
				var state struct {
					Resources []struct {
						Type string `json:"type"`
						Name string `json:"name"`
					} `json:"resources"`
				}
				if json.Unmarshal(raw, &state) == nil {
					for _, r := range state.Resources {
						if r.Type != "" && r.Name != "" {
							targets = append(targets, r.Type+"."+r.Name)
						}
					}
				}
			}
		}
		if len(targets) == 0 && time.Now().Before(deadline) {
			matches, _ := filepath.Glob(filepath.Join(project, "*.tf"))
			for _, tf := range matches {
				if time.Now().After(deadline) {
					break
				}
				if raw, err := os.ReadFile(tf); err == nil {
					for _, m := range tfResourcePattern.FindAllStringSubmatch(string(raw), -1) {
						targets = append(targets, m[1]+"."+m[2])
					}
				}
			}
		}
	}
	summary := tool + " destroy tears down managed infrastructure"
	if len(targets) > 0 {
		summary = fmt.Sprintf("%s destroy affects %d resource(s) [%s]", tool, len(targets), strings.Join(capTargets(targets, 4), ", "))
	}
	return &BlastReport{
		Operation:      tool + " destroy",
		EstimatedFiles: len(targets),
		Targets:        capTargets(targets, 4),
		Summary:        summary,
	}
}

// AnalyzeSQLBlastRadius extracts operation type and target table/object names
// from destructive PostgreSQL queries in sub-millisecond time.
func AnalyzeSQLBlastRadius(query string) *BlastReport {
	tokens := sqlBlastTokens(query)
	if len(tokens) == 0 {
		return nil
	}
	// Split into statements by ';'.
	var stmts [][]string
	var cur []string
	for _, tok := range tokens {
		if tok == ";" {
			if len(cur) > 0 {
				stmts = append(stmts, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		stmts = append(stmts, cur)
	}

	var ops []string
	var allTargets []string
	seenTarget := make(map[string]struct{})
	addTarget := func(t string) {
		if t == "" {
			return
		}
		if _, ok := seenTarget[t]; !ok {
			seenTarget[t] = struct{}{}
			allTargets = append(allTargets, t)
		}
	}

	for _, stmt := range stmts {
		op, targets := classifySQLStatement(stmt)
		if op == "" {
			continue
		}
		ops = append(ops, op)
		for _, t := range targets {
			addTarget(t)
		}
	}
	if len(ops) == 0 {
		return nil
	}
	opLabel := ops[0]
	displayTargets := capTargets(allTargets, 5)
	summary := opLabel
	if len(displayTargets) > 0 {
		summary += " on [" + strings.Join(displayTargets, ", ") + "]"
	}
	return &BlastReport{
		Operation: opLabel,
		Targets:   displayTargets,
		Summary:   summary,
	}
}

func classifySQLStatement(tokens []string) (string, []string) {
	for i := 0; i < len(tokens); i++ {
		upper := strings.ToUpper(tokens[i])
		switch upper {
		case "DROP":
			kind := "DROP"
			idx := i + 1
			if idx < len(tokens) {
				next := strings.ToUpper(tokens[idx])
				if next == "TABLE" || next == "SCHEMA" || next == "DATABASE" || next == "VIEW" || next == "INDEX" {
					kind = "DROP " + next
					idx++
				}
			}
			if idx+1 < len(tokens) && strings.EqualFold(tokens[idx], "IF") && strings.EqualFold(tokens[idx+1], "EXISTS") {
				idx += 2
			}
			return kind, collectSQLTargets(tokens[idx:])

		case "TRUNCATE":
			idx := i + 1
			if idx < len(tokens) && strings.EqualFold(tokens[idx], "TABLE") {
				idx++
			}
			if idx < len(tokens) && strings.EqualFold(tokens[idx], "ONLY") {
				idx++
			}
			return "TRUNCATE", collectSQLTargets(tokens[idx:])

		case "DELETE":
			idx := i + 1
			if idx < len(tokens) && strings.EqualFold(tokens[idx], "FROM") {
				idx++
			}
			if idx < len(tokens) && strings.EqualFold(tokens[idx], "ONLY") {
				idx++
			}
			var targets []string
			if idx < len(tokens) && isSQLTargetIdent(tokens[idx]) {
				targets = append(targets, tokens[idx])
			}
			hasWhere := false
			for j := idx; j < len(tokens); j++ {
				if strings.EqualFold(tokens[j], "WHERE") {
					hasWhere = true
					break
				}
			}
			if !hasWhere {
				return "DELETE (no WHERE)", targets
			}
			return "DELETE", targets

		case "ALTER":
			kind := "ALTER"
			idx := i + 1
			if idx < len(tokens) {
				next := strings.ToUpper(tokens[idx])
				if next == "TABLE" || next == "SCHEMA" || next == "DATABASE" {
					kind = "ALTER " + next
					idx++
				}
			}
			if idx+1 < len(tokens) && strings.EqualFold(tokens[idx], "IF") && strings.EqualFold(tokens[idx+1], "EXISTS") {
				idx += 2
			}
			if idx < len(tokens) && strings.EqualFold(tokens[idx], "ONLY") {
				idx++
			}
			var targets []string
			if idx < len(tokens) && isSQLTargetIdent(tokens[idx]) {
				targets = append(targets, tokens[idx])
			}
			return kind, targets
		}
	}
	return "", nil
}

func collectSQLTargets(tokens []string) []string {
	var targets []string
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if tok == "," {
			continue
		}
		upper := strings.ToUpper(tok)
		if upper == "CASCADE" || upper == "RESTRICT" || upper == "RESTART" || upper == "CONTINUE" {
			break
		}
		if isSQLTargetIdent(tok) {
			targets = append(targets, tok)
			if i+1 >= len(tokens) || tokens[i+1] != "," {
				break
			}
			continue
		}
		break
	}
	return targets
}

func isSQLTargetIdent(tok string) bool {
	if tok == "" || tok == "," || tok == ";" || tok == "(" || tok == ")" {
		return false
	}
	return true
}

func sqlBlastTokens(query string) []string {
	var tokens []string
	for i := 0; i < len(query); {
		switch {
		case query[i] == '-' && i+1 < len(query) && query[i+1] == '-':
			i += 2
			for i < len(query) && query[i] != '\n' {
				i++
			}
		case query[i] == '/' && i+1 < len(query) && query[i+1] == '*':
			i += 2
			depth := 1
			for i < len(query) && depth > 0 {
				if i+1 < len(query) && query[i] == '/' && query[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < len(query) && query[i] == '*' && query[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
		case query[i] == '\'':
			i++
			for i < len(query) {
				if query[i] == '\'' {
					i++
					if i < len(query) && query[i] == '\'' {
						i++
						continue
					}
					break
				}
				if query[i] == '\\' && i+1 < len(query) {
					i += 2
				} else {
					i++
				}
			}
		case query[i] == '$':
			end := i + 1
			for end < len(query) && (query[end] == '_' || query[end] >= 'a' && query[end] <= 'z' || query[end] >= 'A' && query[end] <= 'Z' || query[end] >= '0' && query[end] <= '9') {
				end++
			}
			if end < len(query) && query[end] == '$' {
				delim := query[i : end+1]
				if closeAt := strings.Index(query[end+1:], delim); closeAt >= 0 {
					i = end + 1 + closeAt + len(delim)
				} else {
					i = len(query)
				}
			} else {
				i++
			}
		case query[i] == ';' || query[i] == ',':
			tokens = append(tokens, string(query[i]))
			i++
		case isSQLIdentChar(query[i]) || query[i] == '"':
			start := i
			for i < len(query) && (isSQLIdentChar(query[i]) || query[i] == '.' || query[i] == '"') {
				i++
			}
			ident := strings.ReplaceAll(query[start:i], `"`, "")
			if ident != "" {
				tokens = append(tokens, ident)
			}
		default:
			i++
		}
	}
	return tokens
}

func isSQLIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func hasFlag(args []string, want string) bool {
	for _, a := range args {
		if strings.EqualFold(a, want) {
			return true
		}
	}
	return false
}

func capTargets(targets []string, max int) []string {
	if len(targets) <= max {
		return append([]string(nil), targets...)
	}
	out := append([]string(nil), targets[:max]...)
	return append(out, fmt.Sprintf("+%d more", len(targets)-max))
}
