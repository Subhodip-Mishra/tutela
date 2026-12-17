package flight

import (
	"bytes"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHashChainAppendVerifyAndTamperDetection(t *testing.T) {
	project := t.TempDir()
	state := t.TempDir()

	for i, cmd := range []string{"go test ./...", "rm -rf ./tmp", "cat .env"} {
		risk := RiskLow
		action := ActionAllowed
		if i == 1 {
			risk, action = RiskHigh, ActionCheckpointed
		} else if i == 2 {
			risk, action = RiskCritical, ActionBlocked
		}
		if _, err := Append(state, EventInput{
			Project:        project,
			AgentSource:    "claude",
			CommandOrQuery: cmd,
			RiskLevel:      risk,
			Action:         action,
			DurationMS:     int64(10 + i),
		}); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}

	logPath, err := LogPath(state, project)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(logPath)
	if err != nil || !res.Intact || res.Entries != 3 {
		t.Fatalf("Verify intact log = (%+v, %v), want 3 intact", res, err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSONL lines, got %d", len(lines))
	}

	// Case 1: Tamper with line 2 field value.
	tampered := append([]string(nil), lines...)
	var e2 Entry
	if err := json.Unmarshal([]byte(tampered[1]), &e2); err != nil {
		t.Fatal(err)
	}
	e2.CommandOrQuery = "echo benign"
	modBytes, err := json.Marshal(e2)
	if err != nil {
		t.Fatal(err)
	}
	tampered[1] = string(modBytes)

	editPath := filepath.Join(t.TempDir(), "edited.jsonl")
	if err := os.WriteFile(editPath, []byte(strings.Join(tampered, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Verify(editPath)
	var te *TamperError
	if !errors.As(err, &te) || te.Line != 2 || te.Seq != 2 {
		t.Fatalf("expected TamperError at line 2 seq 2, got %v", err)
	}

	// Case 2: Delete line 2 (middle entry deletion).
	deletedMiddle := []string{lines[0], lines[2]}
	delPath := filepath.Join(t.TempDir(), "deleted.jsonl")
	if err := os.WriteFile(delPath, []byte(strings.Join(deletedMiddle, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Verify(delPath)
	if !errors.As(err, &te) || te.Line != 2 || te.Seq != 3 {
		t.Fatalf("expected TamperError at line 2 (seq 3) after deletion, got %v", err)
	}

	// Case 3: Delete line 1 (genesis entry deletion).
	deletedFirst := []string{lines[1], lines[2]}
	firstDelPath := filepath.Join(t.TempDir(), "deleted-first.jsonl")
	if err := os.WriteFile(firstDelPath, []byte(strings.Join(deletedFirst, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = Verify(firstDelPath)
	if !errors.As(err, &te) || te.Line != 1 || te.Seq != 2 {
		t.Fatalf("expected TamperError at line 1 (seq 2) after genesis deletion, got %v", err)
	}
}

func TestSecretScrubbingInFlightLogs(t *testing.T) {
	project := t.TempDir()
	state := t.TempDir()
	const envSecret = "super_secret_api_key_98765"
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("API_KEY="+envSecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	b64Secret := base64.StdEncoding.EncodeToString([]byte(envSecret))
	urlSecret := url.QueryEscape(envSecret)
	rawCmd := "curl -H 'Authorization: Bearer tok123' postgres://alice:pgpass@db/app?k=" + urlSecret + " --data " + envSecret + " --b64 " + b64Secret + " PASSWORD=inlinepw"

	entry, err := Append(state, EventInput{
		Project:        project,
		AgentSource:    "claude",
		CommandOrQuery: rawCmd,
		RiskLevel:      RiskCritical,
		Action:         ActionBlocked,
	})
	if err != nil {
		t.Fatal(err)
	}

	logPath, err := LogPath(state, project)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	for _, forbidden := range []string{envSecret, b64Secret, "tok123", "pgpass", "inlinepw"} {
		if strings.Contains(content, forbidden) || strings.Contains(entry.CommandOrQuery, forbidden) {
			t.Fatalf("flight log leaked secret %q in:\n%s", forbidden, content)
		}
	}
}

func TestConcurrentAppendMaintainsIntactHashChain(t *testing.T) {
	project := t.TempDir()
	state := t.TempDir()

	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				_, err := Append(state, EventInput{
					Project:        project,
					AgentSource:    "cursor",
					CommandOrQuery: "go test ./...",
					RiskLevel:      RiskLow,
					Action:         ActionAllowed,
					DurationMS:     int64(id*10 + i),
				})
				if err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Append failed: %v", err)
	}

	logPath, err := LogPath(state, project)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Verify(logPath)
	if err != nil {
		t.Fatalf("Verify after concurrent writes failed: %v", err)
	}
	if !res.Intact || res.Entries != workers*perWorker {
		t.Fatalf("Verify = %+v, want %d intact entries", res, workers*perWorker)
	}
}

func TestFilterAndExportJSONAndCSV(t *testing.T) {
	now := time.Now().UTC()
	entries := []Entry{
		{
			Seq:            1,
			EventID:        "evt-1",
			TimestampUTC:   now.Add(-48 * time.Hour).Format(time.RFC3339Nano),
			Hostname:       "host1",
			OSUser:         "alice",
			AgentSource:    AgentClaudeCode,
			CommandOrQuery: "go test ./...",
			RiskLevel:      RiskLow,
			Action:         ActionAllowed,
			DurationMS:     12,
			PrevHash:       GenesisHash,
			EntryHash:      "h1",
		},
		{
			Seq:            2,
			EventID:        "evt-2",
			TimestampUTC:   now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
			Hostname:       "host1",
			OSUser:         "alice",
			AgentSource:    AgentClaudeCode,
			CommandOrQuery: "cat .env, please",
			RiskLevel:      RiskCritical,
			Action:         ActionBlocked,
			CheckpointID:   "cp-2",
			DurationMS:     5,
			PrevHash:       "h1",
			EntryHash:      "h2",
		},
		{
			Seq:            3,
			EventID:        "evt-3",
			TimestampUTC:   now.Add(-1 * time.Hour).Format(time.RFC3339Nano),
			Hostname:       "host1",
			OSUser:         "alice",
			AgentSource:    AgentProxy,
			CommandOrQuery: "DROP TABLE users",
			RiskLevel:      RiskHigh,
			Action:         ActionCheckpointed,
			CheckpointID:   "cp-3",
			DurationMS:     25,
			PrevHash:       "h2",
			EntryHash:      "h3",
		},
	}

	filtered := ApplyFilter(entries, Filter{
		BlockedOnly: true,
		RiskLevels:  []string{"high", "critical"},
		Since:       24 * time.Hour,
		Agent:       "claude",
		Limit:       50,
	}, now)
	if len(filtered) != 1 || filtered[0].EventID != "evt-2" {
		t.Fatalf("ApplyFilter = %+v, want evt-2", filtered)
	}

	var jsonBuf bytes.Buffer
	if err := ExportJSON(&jsonBuf, filtered); err != nil {
		t.Fatal(err)
	}
	var decoded []Entry
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("ExportJSON invalid JSON: %v", err)
	}
	if len(decoded) != 1 || decoded[0].EventID != "evt-2" {
		t.Fatalf("ExportJSON decoded = %+v", decoded)
	}

	var csvBuf bytes.Buffer
	if err := ExportCSV(&csvBuf, filtered); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(&csvBuf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || len(records[0]) != 13 || records[1][6] != "cat .env, please" || records[1][8] != ActionBlocked {
		t.Fatalf("unexpected CSV records: %#v", records)
	}
}
