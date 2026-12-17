package interceptor

import (
	"bufio"
	"encoding/base64"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const RedactedSecret = "***REDACTED_BY_TUTELA***"

func LoadEnvSecrets(project string, patterns []string) []string {
	var secrets []string
	seen := make(map[string]struct{})
	for _, pattern := range patterns {
		matches, _ := filepath.Glob(filepath.Join(project, pattern))
		for _, matchPath := range matches {
			info, err := os.Stat(matchPath)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			file, err := os.Open(matchPath)
			if err != nil {
				continue
			}
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				line := strings.TrimSpace(scanner.Text())
				if strings.HasPrefix(line, "export ") {
					line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
				}
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				_, value, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				value = strings.TrimSpace(value)
				if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
					value = value[1 : len(value)-1]
				}
				if value == "" {
					continue
				}
				if _, ok := seen[value]; !ok {
					seen[value] = struct{}{}
					secrets = append(secrets, value)
				}
			}
			_ = file.Close()
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	return secrets
}

func RedactSecrets(value string, secrets []string) string {
	res, _ := redactPreparedSecrets(value, expandSecrets(secrets))
	return res
}

func redactPreparedSecrets(value string, secrets []string) (string, int) {
	count := 0
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if n := strings.Count(value, secret); n > 0 {
			count += n
			value = strings.ReplaceAll(value, secret, RedactedSecret)
		}
	}
	return value, count
}

func expandSecrets(secrets []string) []string {
	seen := make(map[string]struct{}, len(secrets)*4)
	expanded := make([]string, 0, len(secrets)*4)
	add := func(candidate string) {
		if candidate == "" {
			return
		}
		if _, ok := seen[candidate]; ok {
			return
		}
		seen[candidate] = struct{}{}
		expanded = append(expanded, candidate)
	}
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		add(secret)
		if len(secret) < minEncodedSecretLen {
			continue
		}
		raw := []byte(secret)
		add(base64.StdEncoding.EncodeToString(raw))
		add(base64.RawStdEncoding.EncodeToString(raw))
		add(base64.URLEncoding.EncodeToString(raw))
		add(base64.RawURLEncoding.EncodeToString(raw))
		withLF := []byte(secret + "\n")
		add(base64.StdEncoding.EncodeToString(withLF))
		add(base64.RawStdEncoding.EncodeToString(withLF))
		withCRLF := []byte(secret + "\r\n")
		add(base64.StdEncoding.EncodeToString(withCRLF))
		add(base64.RawStdEncoding.EncodeToString(withCRLF))

		queryEsc := url.QueryEscape(secret)
		pathEsc := url.PathEscape(secret)
		compEsc := strings.ReplaceAll(queryEsc, "+", "%20")
		for _, enc := range []string{queryEsc, pathEsc, compEsc} {
			add(enc)
			add(lowercasePercentHex(enc))
		}
	}
	sort.Slice(expanded, func(i, j int) bool {
		if len(expanded[i]) != len(expanded[j]) {
			return len(expanded[i]) > len(expanded[j])
		}
		return expanded[i] < expanded[j]
	})
	return expanded
}

func lowercasePercentHex(value string) string {
	if !strings.ContainsRune(value, '%') {
		return value
	}
	buf := []byte(value)
	changed := false
	for i := 0; i+2 < len(buf); i++ {
		if buf[i] == '%' && isHexByte(buf[i+1]) && isHexByte(buf[i+2]) {
			for j := i + 1; j <= i+2; j++ {
				if buf[j] >= 'A' && buf[j] <= 'F' {
					buf[j] += 'a' - 'A'
					changed = true
				}
			}
			i += 2
		}
	}
	if !changed {
		return value
	}
	return string(buf)
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

type SecretRedactingWriter struct {
	mu         sync.Mutex
	out        io.Writer
	secrets    []string
	buffer     []byte
	maxSecret  int
	redactions int
	err        error
}

func NewSecretRedactingWriter(out io.Writer, secrets []string) *SecretRedactingWriter {
	prepared := expandSecrets(secrets)
	w := &SecretRedactingWriter{out: out, secrets: prepared}
	for _, secret := range prepared {
		if len(secret) > w.maxSecret {
			w.maxSecret = len(secret)
		}
	}
	return w
}

func (w *SecretRedactingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return 0, w.err
	}
	if w.maxSecret == 0 {
		n, err := w.out.Write(p)
		if err != nil {
			w.err = err
		}
		return n, err
	}
	w.buffer = append(w.buffer, p...)
	safeEnd := len(w.buffer) - w.maxSecret + 1
	if safeEnd > 0 {
		cut := safeEnd
		bufStr := string(w.buffer)
		for {
			nextCut := cut
			for _, secret := range w.secrets {
				for start := 0; start < nextCut; {
					idx := strings.Index(bufStr[start:], secret)
					if idx < 0 {
						break
					}
					idx += start
					if idx >= nextCut {
						break
					}
					if idx+len(secret) > nextCut {
						nextCut = idx
						break
					}
					start = idx + len(secret)
				}
				if nextCut == 0 {
					break
				}
			}
			if nextCut == cut {
				break
			}
			cut = nextCut
			if cut == 0 {
				break
			}
		}
		if cut > 0 {
			w.flushPrefix(cut)
		}
	}
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

func (w *SecretRedactingWriter) flushPrefix(cut int) {
	text, count := redactPreparedSecrets(string(w.buffer[:cut]), w.secrets)
	w.redactions += count
	_, w.err = io.WriteString(w.out, text)
	remaining := copy(w.buffer, w.buffer[cut:])
	w.buffer = w.buffer[:remaining]
}

func (w *SecretRedactingWriter) Redactions() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.redactions
}

func (w *SecretRedactingWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return w.err
	}
	if len(w.buffer) > 0 {
		w.flushPrefix(len(w.buffer))
	}
	return w.err
}
