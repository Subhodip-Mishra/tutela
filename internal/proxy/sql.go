package proxy

import "strings"

var destructiveSQL = map[string]struct{}{
	"DROP": {}, "DELETE": {}, "TRUNCATE": {}, "ALTER": {},
}

func IsDestructiveSQL(query string) bool {
	for _, token := range sqlTokens(query) {
		if _, ok := destructiveSQL[token]; ok {
			return true
		}
	}
	return false
}

func sqlTokens(query string) []string {
	tokens := make([]string, 0)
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
		case query[i] == '"':
			i++
			for i < len(query) {
				if query[i] == '"' {
					i++
					if i < len(query) && query[i] == '"' {
						i++
						continue
					}
					break
				}
				i++
			}
		case query[i] == '$':
			end := i + 1
			for end < len(query) && (query[end] == '_' || query[end] >= 'a' && query[end] <= 'z' || query[end] >= 'A' && query[end] <= 'Z' || query[end] >= '0' && query[end] <= '9') {
				end++
			}
			if end < len(query) && query[end] == '$' {
				delimiter := query[i : end+1]
				if closeAt := strings.Index(query[end+1:], delimiter); closeAt >= 0 {
					i = end + 1 + closeAt + len(delimiter)
				} else {
					i = len(query)
				}
			} else {
				i++
			}
		case isSQLWord(query[i]):
			start := i
			for i < len(query) && isSQLWord(query[i]) {
				i++
			}
			tokens = append(tokens, strings.ToUpper(query[start:i]))
		default:
			i++
		}
	}
	return tokens
}

func isSQLWord(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b == '_'
}
