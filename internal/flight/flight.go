package flight

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/subhodip/tutela/internal/interceptor"
)

const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

const (
	RiskLow      = "low"
	RiskMedium   = "medium"
	RiskHigh     = "high"
	RiskCritical = "critical"

	ActionAllowed      = "allowed"
	ActionCheckpointed = "checkpointed"
	ActionBlocked      = "blocked"
	ActionRedacted     = "redacted"
	ActionRestored     = "restored"

	AgentClaudeCode = "claude-code"
	AgentCursor     = "cursor"
	AgentCodex      = "codex"
	AgentProxy      = "proxy"
	AgentManual     = "manual"
)

var pathLocks sync.Map // map[string]*sync.Mutex

func lockForPath(path string) *sync.Mutex {
	clean := filepath.Clean(path)
	if m, ok := pathLocks.Load(clean); ok {
		return m.(*sync.Mutex)
	}
	actual, _ := pathLocks.LoadOrStore(clean, &sync.Mutex{})
	return actual.(*sync.Mutex)
}

type BlastRadius struct {
	Operation      string   `json:"operation"`
	EstimatedFiles int      `json:"estimated_files,omitempty"`
	Targets        []string `json:"targets,omitempty"`
	Summary        string   `json:"summary"`
}

type Entry struct {
	Seq            int64        `json:"seq"`
	EventID        string       `json:"event_id"`
	TimestampUTC   string       `json:"timestamp_utc"`
	Hostname       string       `json:"hostname"`
	OSUser         string       `json:"os_user"`
	AgentSource    string       `json:"agent_source"`
	CommandOrQuery string       `json:"command_or_query"`
	RiskLevel      string       `json:"risk_level"`
	Action         string       `json:"action"`
	CheckpointID   string       `json:"checkpoint_id"`
	DurationMS     int64        `json:"duration_ms"`
	BlastRadius    *BlastRadius `json:"blast_radius,omitempty"`
	PrevHash       string       `json:"prev_hash"`
	EntryHash      string       `json:"entry_hash"`
}

type canonicalPayload struct {
	Seq            int64        `json:"seq"`
	EventID        string       `json:"event_id"`
	TimestampUTC   string       `json:"timestamp_utc"`
	Hostname       string       `json:"hostname"`
	OSUser         string       `json:"os_user"`
	AgentSource    string       `json:"agent_source"`
	CommandOrQuery string       `json:"command_or_query"`
	RiskLevel      string       `json:"risk_level"`
	Action         string       `json:"action"`
	CheckpointID   string       `json:"checkpoint_id"`
	DurationMS     int64        `json:"duration_ms"`
	BlastRadius    *BlastRadius `json:"blast_radius,omitempty"`
}

type EventInput struct {
	Project        string
	EnvPatterns    []string
	Secrets        []string
	AgentSource    string
	CommandOrQuery string
	RiskLevel      string
	Action         string
	CheckpointID   string
	DurationMS     int64
	BlastRadius    *BlastRadius
}

type Filter struct {
	BlockedOnly bool
	RiskLevels  []string
	Since       time.Duration
	Agent       string
	Limit       int
}

type VerificationResult struct {
	Path    string
	Entries int
	Intact  bool
}

type TamperError struct {
	Line   int
	Seq    int64
	Reason string
}

func (e *TamperError) Error() string {
	if e.Seq > 0 {
		return fmt.Sprintf("flight recorder tamper detected at line %d (seq %d): %s", e.Line, e.Seq, e.Reason)
	}
	return fmt.Sprintf("flight recorder tamper detected at line %d: %s", e.Line, e.Reason)
}

// ProjectID returns a stable, filesystem-safe identifier for a project path.
func ProjectID(project string) (string, error) {
	abs, err := filepath.Abs(project)
	if err != nil {
		return "", fmt.Errorf("resolve project path for flight log: %w", err)
	}
	clean := filepath.Clean(abs)
	sum := sha256.Sum256([]byte(clean))
	base := strings.ToLower(filepath.Base(clean))
	var safe strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			safe.WriteRune(r)
		} else if r == '.' || r == ' ' {
			safe.WriteByte('-')
		}
	}
	prefix := strings.Trim(safe.String(), "-")
	if prefix == "" {
		prefix = "project"
	}
	if len(prefix) > 24 {
		prefix = prefix[:24]
	}
	return prefix + "-" + hex.EncodeToString(sum[:6]), nil
}

// LogPath returns the JSONL flight log path under <stateDir>/logs/<project-id>.jsonl.
func LogPath(stateDir, project string) (string, error) {
	root, err := filepath.Abs(stateDir)
	if err != nil {
		return "", fmt.Errorf("resolve state directory for flight log: %w", err)
	}
	id, err := ProjectID(project)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Clean(root), "logs", id+".jsonl"), nil
}

// NormalizeAgentSource maps short agent names to canonical Flight Recorder sources.
func NormalizeAgentSource(agent string) string {
	switch strings.ToLower(strings.TrimSpace(agent)) {
	case "claude", "claude-code":
		return AgentClaudeCode
	case "cursor":
		return AgentCursor
	case "codex":
		return AgentCodex
	case "proxy":
		return AgentProxy
	case "manual", "cli", "wrap", "try":
		return AgentManual
	default:
		if agent == "" {
			return AgentManual
		}
		return strings.ToLower(strings.TrimSpace(agent))
	}
}

// ScrubCommand removes raw .env secrets, encoded secret variants, credential
// assignments/URLs, and control characters before writing to the audit log.
func ScrubCommand(project string, envPatterns, extraSecrets []string, raw string) string {
	secrets := make([]string, 0, len(extraSecrets)+8)
	secrets = append(secrets, extraSecrets...)
	if project != "" {
		patterns := envPatterns
		if len(patterns) == 0 {
			patterns = []string{".env", ".env.*"}
		}
		secrets = append(secrets, interceptor.LoadEnvSecrets(project, patterns)...)
	}
	scrubbed := interceptor.RedactSecrets(raw, secrets)
	scrubbed = interceptor.Redact(scrubbed)
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, scrubbed)
}

func ComputeHash(prevHash string, e Entry) (string, error) {
	payload := canonicalPayload{
		Seq:            e.Seq,
		EventID:        e.EventID,
		TimestampUTC:   e.TimestampUTC,
		Hostname:       e.Hostname,
		OSUser:         e.OSUser,
		AgentSource:    e.AgentSource,
		CommandOrQuery: e.CommandOrQuery,
		RiskLevel:      e.RiskLevel,
		Action:         e.Action,
		CheckpointID:   e.CheckpointID,
		DurationMS:     e.DurationMS,
		BlastRadius:    e.BlastRadius,
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal canonical flight entry: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Append writes a hash-chained event entry to the project's JSONL flight log
// using both an in-process mutex and an OS-level exclusive file lock.
func Append(stateDir string, input EventInput) (Entry, error) {
	logPath, err := LogPath(stateDir, input.Project)
	if err != nil {
		return Entry{}, err
	}
	if err := os.MkdirAll(filepath.Dir(logPath), 0700); err != nil {
		return Entry{}, fmt.Errorf("create flight log directory: %w", err)
	}

	mu := lockForPath(logPath)
	mu.Lock()
	defer mu.Unlock()

	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return Entry{}, fmt.Errorf("open flight log %s: %w", logPath, err)
	}
	defer file.Close()

	if err := lockFile(file); err != nil {
		return Entry{}, fmt.Errorf("lock flight log %s: %w", logPath, err)
	}
	defer func() { _ = unlockFile(file) }()

	lastSeq, lastHash, needsNewline, err := readChainTail(file)
	if err != nil {
		return Entry{}, err
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	username := currentOSUser()
	duration := input.DurationMS
	if duration < 0 {
		duration = 0
	}

	entry := Entry{
		Seq:            lastSeq + 1,
		EventID:        uuid.NewString(),
		TimestampUTC:   time.Now().UTC().Format(time.RFC3339Nano),
		Hostname:       host,
		OSUser:         username,
		AgentSource:    NormalizeAgentSource(input.AgentSource),
		CommandOrQuery: ScrubCommand(input.Project, input.EnvPatterns, input.Secrets, input.CommandOrQuery),
		RiskLevel:      normalizeRisk(input.RiskLevel),
		Action:         normalizeAction(input.Action),
		CheckpointID:   input.CheckpointID,
		DurationMS:     duration,
		BlastRadius:    input.BlastRadius,
		PrevHash:       lastHash,
	}
	entry.EntryHash, err = ComputeHash(entry.PrevHash, entry)
	if err != nil {
		return Entry{}, err
	}

	line, err := json.Marshal(entry)
	if err != nil {
		return Entry{}, fmt.Errorf("encode flight entry: %w", err)
	}
	if _, err := file.Seek(0, io.SeekEnd); err != nil {
		return Entry{}, fmt.Errorf("seek flight log end: %w", err)
	}
	if needsNewline {
		if _, err := file.Write([]byte("\n")); err != nil {
			return Entry{}, fmt.Errorf("terminate previous flight log line: %w", err)
		}
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
		return Entry{}, fmt.Errorf("write flight log entry: %w", err)
	}
	if err := file.Sync(); err != nil {
		return Entry{}, fmt.Errorf("sync flight log entry: %w", err)
	}
	return entry, nil
}

func readChainTail(file *os.File) (int64, string, bool, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, "", false, fmt.Errorf("inspect flight log: %w", err)
	}
	if info.Size() == 0 {
		return 0, GenesisHash, false, nil
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return 0, "", false, fmt.Errorf("rewind flight log: %w", err)
	}
	reader := bufio.NewReader(file)
	var lastLine []byte
	var lastLineNum int
	var endedWithNewline bool
	lineNum := 0
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			endedWithNewline = line[len(line)-1] == '\n'
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				lastLine = trimmed
				lastLineNum = lineNum
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, "", false, fmt.Errorf("read flight log tail: %w", err)
		}
	}
	if len(lastLine) == 0 {
		return 0, GenesisHash, false, nil
	}
	var last Entry
	if err := json.Unmarshal(lastLine, &last); err != nil {
		return 0, "", false, &TamperError{Line: lastLineNum, Reason: fmt.Sprintf("corrupt trailing JSON: %v", err)}
	}
	if last.Seq < 1 || last.EntryHash == "" {
		return 0, "", false, &TamperError{Line: lastLineNum, Seq: last.Seq, Reason: "missing sequence number or entry_hash"}
	}
	return last.Seq, last.EntryHash, !endedWithNewline, nil
}

func currentOSUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	for _, key := range []string{"USER", "USERNAME"} {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return "unknown"
}

func normalizeRisk(risk string) string {
	switch strings.ToLower(strings.TrimSpace(risk)) {
	case RiskLow, RiskMedium, RiskHigh, RiskCritical:
		return strings.ToLower(strings.TrimSpace(risk))
	default:
		return RiskLow
	}
}

func normalizeAction(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case ActionAllowed, ActionCheckpointed, ActionBlocked, ActionRedacted, ActionRestored:
		return strings.ToLower(strings.TrimSpace(action))
	default:
		return ActionAllowed
	}
}

// Read returns all entries in the flight log file (empty slice if the file does not exist).
func Read(logPath string) ([]Entry, error) {
	file, err := os.Open(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open flight log %s: %w", logPath, err)
	}
	defer file.Close()

	reader := bufio.NewReader(file)
	var entries []Entry
	lineNum := 0
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				var entry Entry
				if unmarshalErr := json.Unmarshal(trimmed, &entry); unmarshalErr != nil {
					return nil, fmt.Errorf("parse flight log line %d: %w", lineNum, unmarshalErr)
				}
				entries = append(entries, entry)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read flight log line %d: %w", lineNum+1, err)
		}
	}
	return entries, nil
}

// Verify checks the entire SHA-256 hash chain of logPath and reports the exact
// line and sequence number if any line was modified, deleted, reordered, or inserted.
func Verify(logPath string) (VerificationResult, error) {
	res := VerificationResult{Path: logPath}
	file, err := os.Open(logPath)
	if errors.Is(err, os.ErrNotExist) {
		res.Intact = true
		return res, nil
	}
	if err != nil {
		return res, fmt.Errorf("open flight log %s: %w", logPath, err)
	}
	defer file.Close()

	reader := bufio.NewReader(file)
	expectedSeq := int64(1)
	expectedPrev := GenesisHash
	lineNum := 0

	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			lineNum++
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				return res, &TamperError{Line: lineNum, Seq: expectedSeq, Reason: "unexpected blank line in append-only log"}
			}
			var entry Entry
			if err := json.Unmarshal(trimmed, &entry); err != nil {
				return res, &TamperError{Line: lineNum, Seq: expectedSeq, Reason: fmt.Sprintf("invalid JSON: %v", err)}
			}
			if entry.Seq != expectedSeq {
				return res, &TamperError{Line: lineNum, Seq: entry.Seq, Reason: fmt.Sprintf("sequence mismatch (got %d, want %d)", entry.Seq, expectedSeq)}
			}
			if entry.PrevHash != expectedPrev {
				return res, &TamperError{Line: lineNum, Seq: entry.Seq, Reason: "prev_hash does not match preceding entry_hash"}
			}
			computed, err := ComputeHash(entry.PrevHash, entry)
			if err != nil {
				return res, &TamperError{Line: lineNum, Seq: entry.Seq, Reason: err.Error()}
			}
			if entry.EntryHash != computed {
				return res, &TamperError{Line: lineNum, Seq: entry.Seq, Reason: "entry_hash mismatch"}
			}
			res.Entries++
			expectedSeq++
			expectedPrev = entry.EntryHash
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return res, fmt.Errorf("read flight log line %d: %w", lineNum+1, readErr)
		}
	}
	res.Intact = true
	return res, nil
}

// ApplyFilter returns entries matching the provided filter, keeping the latest Limit entries when Limit > 0.
func ApplyFilter(entries []Entry, f Filter, now time.Time) []Entry {
	riskSet := make(map[string]struct{}, len(f.RiskLevels))
	for _, r := range f.RiskLevels {
		if norm := strings.ToLower(strings.TrimSpace(r)); norm != "" {
			riskSet[norm] = struct{}{}
		}
	}
	wantAgent := ""
	if strings.TrimSpace(f.Agent) != "" {
		wantAgent = NormalizeAgentSource(f.Agent)
	}
	var cutoff time.Time
	if f.Since > 0 {
		cutoff = now.UTC().Add(-f.Since)
	}

	filtered := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		if f.BlockedOnly && entry.Action != ActionBlocked {
			continue
		}
		if len(riskSet) > 0 {
			if _, ok := riskSet[strings.ToLower(entry.RiskLevel)]; !ok {
				continue
			}
		}
		if wantAgent != "" && NormalizeAgentSource(entry.AgentSource) != wantAgent {
			continue
		}
		if !cutoff.IsZero() {
			ts, err := time.Parse(time.RFC3339Nano, entry.TimestampUTC)
			if err != nil || ts.Before(cutoff) {
				continue
			}
		}
		filtered = append(filtered, entry)
	}
	if f.Limit > 0 && len(filtered) > f.Limit {
		filtered = filtered[len(filtered)-f.Limit:]
	}
	return filtered
}

func ExportJSON(w io.Writer, entries []Entry) error {
	if entries == nil {
		entries = []Entry{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(entries)
}

func ExportCSV(w io.Writer, entries []Entry) error {
	cw := csv.NewWriter(w)
	header := []string{
		"seq", "event_id", "timestamp_utc", "hostname", "os_user",
		"agent_source", "command_or_query", "risk_level", "action",
		"checkpoint_id", "duration_ms", "prev_hash", "entry_hash",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, e := range entries {
		row := []string{
			strconv.FormatInt(e.Seq, 10),
			e.EventID,
			e.TimestampUTC,
			e.Hostname,
			e.OSUser,
			e.AgentSource,
			e.CommandOrQuery,
			e.RiskLevel,
			e.Action,
			e.CheckpointID,
			strconv.FormatInt(e.DurationMS, 10),
			e.PrevHash,
			e.EntryHash,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
