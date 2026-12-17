package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/subhodip/tutela/internal/interceptor"
	"gopkg.in/yaml.v3"
)

const (
	FileName     = ".tutela-policy.yaml"
	LockFileName = ".tutela-policy.lock"
	maxPolicyBytes = 1 << 20
)

type Policy struct {
	Version         int          `yaml:"version"`
	Environment     string       `yaml:"environment"`
	BlockedCommands []string     `yaml:"blocked_commands"`
	ProtectedFiles  []string     `yaml:"protected_files"`
	SQLGuard        SQLGuardRule `yaml:"sql_guard"`
	Alerts          AlertsConfig `yaml:"alerts"`
}

type SQLGuardRule struct {
	BlockDestructiveInProd bool     `yaml:"block_destructive_in_prod"`
	CheckpointBefore       []string `yaml:"checkpoint_before"`
}

type AlertsConfig struct {
	WebhookURL string   `yaml:"webhook_url"`
	Format     string   `yaml:"format"`
	NotifyOn   []string `yaml:"notify_on"`
}

type LockRecord struct {
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	SyncedAt string `json:"synced_at"`
}

const DefaultTemplate = `# Tutela Team Policy (.tutela-policy.yaml)
# Commit this file to share guardrails, SQL rules, and security alerts across your team.
version: 1

# Environment tier: dev | staging | prod
environment: dev

# Shell command patterns (glob or regex) blocked for AI agents and wrapped commands.
# Prefix with "re:" for explicit regex, or use "*" / "?" for globs.
blocked_commands:
  - "curl * | sh"
  - "curl * | bash"
  - "wget * | sh"
  - "rm -rf /*"

# Additional file globs protected by the Secret Leak Firewall.
protected_files:
  - ".env*"
  - "*.pem"
  - "*.key"
  - "id_rsa*"

# PostgreSQL wire-protocol proxy guardrails.
sql_guard:
  block_destructive_in_prod: true
  checkpoint_before:
    - DROP
    - TRUNCATE
    - ALTER
    - DELETE

# Non-blocking real-time webhook alerts on high-severity security blocks.
alerts:
  # Set webhook_url or use env reference such as ${TUTELA_WEBHOOK_URL}
  webhook_url: ""
  # Payload format: slack | discord | json
  format: json
  # Events: blocked_secret, prod_guard, self_protect
  notify_on:
    - blocked_secret
    - prod_guard
    - self_protect
`

func Defaults() Policy {
	return Policy{
		Version:        1,
		Environment:    "dev",
		ProtectedFiles: []string{".env*", "*.pem", "*.key", "id_rsa*"},
		SQLGuard: SQLGuardRule{
			BlockDestructiveInProd: true,
			CheckpointBefore:       []string{"DROP", "TRUNCATE", "ALTER", "DELETE"},
		},
		Alerts: AlertsConfig{
			Format:   "json",
			NotifyOn: []string{"blocked_secret", "prod_guard", "self_protect"},
		},
	}
}

func WriteDefault(project string, force bool) (string, error) {
	p := filepath.Join(project, FileName)
	if !force {
		if _, err := os.Stat(p); err == nil {
			return "", fmt.Errorf("%s already exists (use --force to overwrite)", p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("inspect %s: %w", p, err)
		}
	}
	if err := os.WriteFile(p, []byte(DefaultTemplate), 0600); err != nil {
		return "", fmt.Errorf("write %s: %w", p, err)
	}
	return p, nil
}

func LoadIfPresent(project string) (Policy, bool, error) {
	p := filepath.Join(project, FileName)
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return Policy{}, false, nil
	}
	if err != nil {
		return Policy{}, false, fmt.Errorf("read %s: %w", p, err)
	}
	pol, err := ParseAndValidate(data, true)
	if err != nil {
		return Policy{}, true, fmt.Errorf("invalid %s: %w", p, err)
	}
	return pol, true, nil
}

// ParseAndValidate parses YAML bytes and validates schema rules. When resolveEnv
// is true, ${VAR} / env:VAR references in alerts.webhook_url are expanded if set
// (or left empty if unset so local dev without webhook secret still runs).
func ParseAndValidate(data []byte, resolveEnv bool) (Policy, error) {
	pol := Defaults()
	if err := yaml.Unmarshal(data, &pol); err != nil {
		return Policy{}, fmt.Errorf("parse YAML: %w", err)
	}
	if pol.Version != 1 {
		return Policy{}, fmt.Errorf("unsupported policy version %d (expected 1)", pol.Version)
	}
	pol.Environment = strings.ToLower(strings.TrimSpace(pol.Environment))
	switch pol.Environment {
	case "dev", "staging", "prod":
	default:
		return Policy{}, fmt.Errorf("invalid environment %q (expected dev, staging, or prod)", pol.Environment)
	}

	for _, pat := range pol.BlockedCommands {
		if _, err := compileCommandPattern(pat); err != nil {
			return Policy{}, fmt.Errorf("invalid blocked_commands pattern %q: %w", pat, err)
		}
	}
	for _, pat := range pol.ProtectedFiles {
		if strings.TrimSpace(pat) == "" {
			return Policy{}, errors.New("protected_files entries must not be empty")
		}
		if _, err := filepath.Match(pat, "sample"); err != nil {
			return Policy{}, fmt.Errorf("invalid protected_files glob %q: %w", pat, err)
		}
	}

	normSQL := make([]string, 0, len(pol.SQLGuard.CheckpointBefore))
	for _, kw := range pol.SQLGuard.CheckpointBefore {
		kw = strings.ToUpper(strings.TrimSpace(kw))
		if kw == "" {
			return Policy{}, errors.New("sql_guard.checkpoint_before entries must not be empty")
		}
		normSQL = append(normSQL, kw)
	}
	pol.SQLGuard.CheckpointBefore = normSQL

	if resolveEnv && pol.Alerts.WebhookURL != "" {
		pol.Alerts.WebhookURL = expandOptionalEnv(pol.Alerts.WebhookURL)
	}
	if pol.Alerts.WebhookURL != "" && !isEnvPlaceholder(pol.Alerts.WebhookURL) {
		parsed, err := url.Parse(pol.Alerts.WebhookURL)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return Policy{}, fmt.Errorf("invalid alerts.webhook_url %q", pol.Alerts.WebhookURL)
		}
	}

	pol.Alerts.Format = strings.ToLower(strings.TrimSpace(pol.Alerts.Format))
	if pol.Alerts.Format == "" {
		pol.Alerts.Format = "json"
	}
	switch pol.Alerts.Format {
	case "slack", "discord", "json":
	default:
		return Policy{}, fmt.Errorf("invalid alerts.format %q (expected slack, discord, or json)", pol.Alerts.Format)
	}

	for i, ev := range pol.Alerts.NotifyOn {
		ev = strings.ToLower(strings.TrimSpace(ev))
		switch ev {
		case "blocked_secret", "prod_guard", "self_protect":
			pol.Alerts.NotifyOn[i] = ev
		default:
			return Policy{}, fmt.Errorf("invalid alerts.notify_on event %q (expected blocked_secret, prod_guard, or self_protect)", ev)
		}
	}

	return pol, nil
}

func isEnvPlaceholder(v string) bool {
	return (strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}")) ||
		strings.HasPrefix(v, "env:") ||
		strings.HasPrefix(v, "$")
}

func expandOptionalEnv(v string) string {
	name := ""
	switch {
	case strings.HasPrefix(v, "env:"):
		name = strings.TrimPrefix(v, "env:")
	case strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}"):
		name = strings.TrimSuffix(strings.TrimPrefix(v, "${"), "}")
	case strings.HasPrefix(v, "$"):
		name = strings.TrimPrefix(v, "$")
	default:
		return v
	}
	if name == "" {
		return ""
	}
	return os.Getenv(name)
}

func compileCommandPattern(pattern string) (*regexp.Regexp, error) {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return nil, errors.New("pattern must not be empty")
	}
	if strings.HasPrefix(trimmed, "re:") {
		return regexp.Compile("(?i)" + strings.TrimPrefix(trimmed, "re:"))
	}
	if strings.HasPrefix(trimmed, "regex:") {
		return regexp.Compile("(?i)" + strings.TrimPrefix(trimmed, "regex:"))
	}
	if len(trimmed) > 2 && strings.HasPrefix(trimmed, "/") && strings.HasSuffix(trimmed, "/") {
		return regexp.Compile("(?i)" + trimmed[1:len(trimmed)-1])
	}
	isGlob := strings.ContainsAny(trimmed, "*?") && !strings.ContainsAny(trimmed, `\^$()|+`)
	if isGlob {
		var b strings.Builder
		b.WriteString("(?i)")
		for i := 0; i < len(trimmed); i++ {
			switch trimmed[i] {
			case '*':
				b.WriteString(".*")
			case '?':
				b.WriteByte('.')
			default:
				b.WriteString(regexp.QuoteMeta(trimmed[i : i+1]))
			}
		}
		return regexp.Compile(b.String())
	}
	return regexp.Compile("(?i)" + trimmed)
}

// MatchesBlockedCommand reports whether command matches any policy blocked_commands entry.
func (p Policy) MatchesBlockedCommand(command string) (string, bool) {
	for _, pat := range p.BlockedCommands {
		re, err := compileCommandPattern(pat)
		if err != nil {
			continue
		}
		if re.MatchString(command) {
			return pat, true
		}
	}
	return "", false
}

// ReadsProtectedFile reports whether a command references any file matching
// policy.ProtectedFiles (beyond built-in ReadsSecretData checks).
func (p Policy) ReadsProtectedFile(shell, command string) (string, bool) {
	if len(p.ProtectedFiles) == 0 {
		return "", false
	}
	// Check individual tokens normalized across slashes and quotes.
	for _, tok := range extractCommandTokens(command) {
		norm := strings.Trim(tok, "\"'`()[]{}:,<>")
		norm = strings.ReplaceAll(norm, "\\", "/")
		base := strings.ToLower(path.Base(path.Clean(norm)))
		if base == "" || base == "." || base == "/" || strings.HasPrefix(base, "-") || strings.ContainsAny(base, " \t") {
			continue
		}
		for _, pat := range p.ProtectedFiles {
			patLower := strings.ToLower(strings.TrimSpace(pat))
			if matched, _ := path.Match(patLower, base); matched {
				return tok, true
			}
		}
	}
	_ = shell
	return "", false
}

func extractCommandTokens(command string) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(command); i++ {
		ch := command[i]
		if quote != 0 {
			if rune(ch) == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = rune(ch)
		case ' ', '\t', '\r', '\n', ';', '|', '&', '<', '>', '(', ')':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return tokens
}

// IsDestructiveSQL evaluates query against sql_guard.checkpoint_before keywords.
func (p Policy) IsDestructiveSQL(query string) bool {
	if len(p.SQLGuard.CheckpointBefore) == 0 {
		return false
	}
	blast := interceptor.AnalyzeSQLBlastRadius(query)
	if blast == nil {
		return false
	}
	opUpper := strings.ToUpper(blast.Operation)
	for _, kw := range p.SQLGuard.CheckpointBefore {
		if strings.HasPrefix(opUpper, strings.ToUpper(kw)) {
			return true
		}
	}
	return false
}

func (p Policy) ShouldNotify(event string) bool {
	if p.Alerts.WebhookURL == "" {
		return false
	}
	for _, candidate := range p.Alerts.NotifyOn {
		if strings.EqualFold(candidate, event) {
			return true
		}
	}
	return false
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func WriteLock(project string, record LockRecord) error {
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("encode policy lock: %w", err)
	}
	data = append(data, '\n')
	lockPath := filepath.Join(project, LockFileName)
	return os.WriteFile(lockPath, data, 0600)
}

func ReadLock(project string) (LockRecord, bool, error) {
	lockPath := filepath.Join(project, LockFileName)
	data, err := os.ReadFile(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return LockRecord{}, false, nil
	}
	if err != nil {
		return LockRecord{}, false, fmt.Errorf("read %s: %w", lockPath, err)
	}
	var rec LockRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return LockRecord{}, true, fmt.Errorf("parse %s: %w", lockPath, err)
	}
	return rec, true, nil
}

// SyncRemote fetches a remote team policy over HTTPS, optionally verifies its
// SHA-256 against expectedSHA256, validates the YAML schema, and writes both
// .tutela-policy.yaml and .tutela-policy.lock atomically.
func SyncRemote(project, remoteURL, expectedSHA256 string, client *http.Client) (Policy, LockRecord, error) {
	parsed, err := url.Parse(strings.TrimSpace(remoteURL))
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return Policy{}, LockRecord{}, fmt.Errorf("policy sync requires a valid https:// URL (got %q)", remoteURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Get(parsed.String())
	if err != nil {
		return Policy{}, LockRecord{}, fmt.Errorf("fetch remote policy: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Policy{}, LockRecord{}, fmt.Errorf("fetch remote policy: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBytes+1))
	if err != nil {
		return Policy{}, LockRecord{}, fmt.Errorf("read remote policy: %w", err)
	}
	if len(data) > maxPolicyBytes {
		return Policy{}, LockRecord{}, errors.New("remote policy exceeds 1 MiB size limit")
	}

	actualHash := SHA256Hex(data)
	if expectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(expectedSHA256), actualHash) {
		return Policy{}, LockRecord{}, fmt.Errorf("remote policy SHA-256 mismatch: got %s, want %s", actualHash, expectedSHA256)
	}
	if headerHash := strings.TrimSpace(resp.Header.Get("X-Tutela-Policy-SHA256")); headerHash != "" && !strings.EqualFold(headerHash, actualHash) {
		return Policy{}, LockRecord{}, fmt.Errorf("remote policy header SHA-256 mismatch: got %s, header %s", actualHash, headerHash)
	}

	pol, err := ParseAndValidate(data, false)
	if err != nil {
		return Policy{}, LockRecord{}, fmt.Errorf("remote policy failed validation: %w", err)
	}

	policyPath := filepath.Join(project, FileName)
	tmp, err := os.CreateTemp(project, ".tutela-policy-*.tmp")
	if err != nil {
		return Policy{}, LockRecord{}, fmt.Errorf("create temp policy file: %w", err)
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return Policy{}, LockRecord{}, fmt.Errorf("write temp policy file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return Policy{}, LockRecord{}, fmt.Errorf("close temp policy file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		_ = os.Remove(tmpPath)
		return Policy{}, LockRecord{}, fmt.Errorf("chmod temp policy file: %w", err)
	}
	if err := os.Rename(tmpPath, policyPath); err != nil {
		_ = os.Remove(tmpPath)
		return Policy{}, LockRecord{}, fmt.Errorf("install synced policy: %w", err)
	}

	rec := LockRecord{
		URL:      parsed.String(),
		SHA256:   actualHash,
		SyncedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := WriteLock(project, rec); err != nil {
		return Policy{}, LockRecord{}, err
	}
	return pol, rec, nil
}
