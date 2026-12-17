package alerts

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/subhodip/tutela/internal/policy"
)

func TestWebhookPayloadFormatsAndSecretScrubbing(t *testing.T) {
	project := t.TempDir()
	const rawSecret = "super_secret_webhook_guard_999"
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("API_KEY="+rawSecret+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"slack", "discord", "json"} {
		received := make(chan []byte, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data, _ := io.ReadAll(r.Body)
			received <- data
			w.WriteHeader(http.StatusOK)
		}))

		pol := policy.Defaults()
		pol.Alerts.WebhookURL = srv.URL
		pol.Alerts.Format = format
		pol.Alerts.NotifyOn = []string{EventBlockedSecret, EventProdGuard, EventSelfProtect}

		Dispatch(pol, AlertEvent{
			Event:       EventBlockedSecret,
			Agent:       "claude",
			Project:     project,
			Command:     "cat .env # " + rawSecret,
			Reason:      "Secret Leak Firewall blocked .env read (" + rawSecret + ")",
			EnvPatterns: []string{".env", ".env.*"},
		})

		select {
		case body := <-received:
			srv.Close()
			if strings.Contains(string(body), rawSecret) {
				t.Fatalf("format %s leaked raw .env secret:\n%s", format, body)
			}
			var decoded map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatalf("format %s produced invalid JSON: %v", format, err)
			}
			switch format {
			case "slack":
				if _, ok := decoded["blocks"]; !ok {
					t.Fatalf("slack payload missing Block Kit blocks: %s", body)
				}
			case "discord":
				if _, ok := decoded["embeds"]; !ok {
					t.Fatalf("discord payload missing embeds: %s", body)
				}
			case "json":
				if decoded["event"] != EventBlockedSecret {
					t.Fatalf("json payload unexpected event: %s", body)
				}
			}
		case <-time.After(2 * time.Second):
			srv.Close()
			t.Fatalf("format %s did not deliver alert within 2s", format)
		}
	}
}

func TestWebhookIgnoresLowSeverityAndNeverBlocksOnSlowOrOfflineServers(t *testing.T) {
	// 1. Non-high-severity event must not fire.
	hit := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- struct{}{}
	}))
	defer srv.Close()

	pol := policy.Defaults()
	pol.Alerts.WebhookURL = srv.URL
	Dispatch(pol, AlertEvent{Event: "allowed_command", Agent: "claude", Command: "go test ./..."})
	select {
	case <-hit:
		t.Fatal("webhook should only fire on blocked_secret, prod_guard, self_protect")
	case <-time.After(50 * time.Millisecond):
	}

	// 2. Slow server (sleeps 5s) must NEVER block caller beyond milliseconds.
	slowRelease := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-slowRelease:
		}
	}))
	defer slowSrv.Close()
	defer close(slowRelease)

	pol.Alerts.WebhookURL = slowSrv.URL
	start := time.Now()
	Dispatch(pol, AlertEvent{Event: EventProdGuard, Agent: "proxy", Command: "DROP TABLE users", Reason: "prod guard"})
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Dispatch blocked for %v on slow server", elapsed)
	}
	// Verify the strict 2s client timeout cancels the in-flight request cleanly.
	if !WaitPending(3 * time.Second) {
		t.Fatal("in-flight webhook did not time out within 2s window")
	}

	// 3. Offline/unreachable endpoint must never block or panic.
	offlineSrv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	offlineURL := offlineSrv.URL
	offlineSrv.Close()
	pol.Alerts.WebhookURL = offlineURL
	start = time.Now()
	Dispatch(pol, AlertEvent{Event: EventSelfProtect, Agent: "cursor", Command: "rm -rf ~/.tutela", Reason: "self protect"})
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Dispatch blocked for %v on offline server", elapsed)
	}
	WaitPending(2 * time.Second)
}
