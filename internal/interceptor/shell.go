package interceptor

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/subhodip/tutela/internal/proxy"
	"mvdan.cc/sh/v3/syntax"
)

var powerShellDestructive = regexp.MustCompile(`(?i)\b(Remove-Item|Clear-Content|del|erase|rd|rmdir)\b`)

func DestructiveShellCommand(shell, source string) (bool, string, error) {
	if TargetsTutelaState(source) {
		return true, "Tutela state protection", nil
	}
	if strings.EqualFold(shell, "powershell") || strings.EqualFold(shell, "pwsh") {
		if powerShellDestructive.MatchString(source) || proxy.IsDestructiveSQL(source) {
			return true, "destructive PowerShell command", nil
		}
		return false, "", nil
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(source), "agent-command")
	if err != nil {
		if powerShellDestructive.MatchString(source) {
			return true, "destructive PowerShell command", nil
		}
		return false, "", fmt.Errorf("parse agent shell command: %w", err)
	}
	destructive := false
	reason := ""
	var parseErr error
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}
		args := make([]string, len(call.Args))
		for i, word := range call.Args {
			literal, ok := staticWord(word)
			if !ok && i == 0 {
				destructive = true
				reason = "dynamic shell command"
				return false
			}
			args[i] = literal
		}
		if len(args) == 0 {
			return true
		}
		if args[0] == "" {
			destructive = true
			reason = "dynamic shell command"
			return false
		}
		if isDestructive, why := DestructiveCommand(args); isDestructive {
			destructive = true
			reason = why
			return false
		}
		name := strings.ToLower(filepath.Base(args[0]))
		if name == "bash" || name == "sh" || name == "dash" {
			for i := 1; i+1 < len(args); i++ {
				if strings.HasPrefix(args[i], "-") && strings.Contains(args[i], "c") {
					if args[i+1] == "" {
						destructive = true
						reason = "dynamic shell command"
						return false
					}
					nested, nestedReason, err := DestructiveShellCommand(name, args[i+1])
					if err != nil {
						parseErr = err
						return false
					}
					if nested {
						destructive = true
						reason = nestedReason
						return false
					}
					break
				}
			}
		}
		return true
	})
	if parseErr != nil {
		return false, "", parseErr
	}
	return destructive, reason, nil
}

func ScriptRunnerShellCommand(shell, source string) (bool, error) {
	if strings.EqualFold(shell, "powershell") || strings.EqualFold(shell, "pwsh") {
		fields := strings.Fields(source)
		return ScriptRunnerCommand(fields), nil
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(source), "agent-command")
	if err != nil {
		return false, fmt.Errorf("parse agent shell command: %w", err)
	}
	found := false
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}
		args := make([]string, len(call.Args))
		for i, word := range call.Args {
			literal, ok := staticWord(word)
			if !ok {
				return true
			}
			args[i] = literal
		}
		if ScriptRunnerCommand(args) {
			found = true
			return false
		}
		return true
	})
	return found, nil
}

func staticWord(word *syntax.Word) (string, bool) {
	var value strings.Builder
	for _, part := range word.Parts {
		switch part := part.(type) {
		case *syntax.Lit:
			value.WriteString(part.Value)
		case *syntax.SglQuoted:
			value.WriteString(part.Value)
		case *syntax.DblQuoted:
			for _, nested := range part.Parts {
				literal, ok := nested.(*syntax.Lit)
				if !ok {
					return "", false
				}
				value.WriteString(literal.Value)
			}
		default:
			return "", false
		}
	}
	return value.String(), true
}
