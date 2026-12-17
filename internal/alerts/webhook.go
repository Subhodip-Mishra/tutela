package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/subhodip/tutela/internal/flight"
	"github.com/subhodip/tutela/internal/policy"
)

const (
	EventBlockedSecret = "blocked_secret"
	EventProdGuard     = "prod_guard"
	EventSelfProtect   = "self_protect"

	WebhookTimeout = 2 * time.Second
)

type AlertEvent struct {
	Event        string
	Agent        string
	Project      string
	Command      string
	Reason       string
	CheckpointID string
	EnvPatterns  []string
}

var (
	pendingWG  sync.WaitGroup
	httpClient = &http.Client{Timeout: WebhookTimeout}
)

// Dispatch sends a high-severity security alert asynchronously with a strict
// 2-second HTTP timeout. It NEVER blocks CLI execution and NEVER includes raw
// .env secret values in the outgoing payload.
func Dispatch(pol policy.Policy, ev AlertEvent) {
	if !isHighSeverityEvent(ev.Event) || !pol.ShouldNotify(ev.Event) {
		return
	}
	payload, err := BuildPayload(pol.Alerts.Format, ev)
	if err != nil {
		return
	}
	targetURL := pol.Alerts.WebhookURL
	pendingWG.Add(1)
	go func() {
		defer pendingWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), WebhookTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Tutela-Security-Alerts/0.2")
		resp, err := httpClient.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}

// WaitPending waits up to timeout for in-flight asynchronous alerts to finish
// (primarily useful in tests). Returns true if all completed within timeout.
func WaitPending(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		pendingWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func isHighSeverityEvent(event string) bool {
	switch strings.ToLower(strings.TrimSpace(event)) {
	case EventBlockedSecret, EventProdGuard, EventSelfProtect:
		return true
	default:
		return false
	}
}

func BuildPayload(format string, ev AlertEvent) ([]byte, error) {
	scrubbedCmd := flight.ScrubCommand(ev.Project, ev.EnvPatterns, nil, ev.Command)
	scrubbedReason := flight.ScrubCommand(ev.Project, ev.EnvPatterns, nil, ev.Reason)
	host, _ := os.Hostname()
	if host == "" {
		host = "unknown"
	}
	ts := time.Now().UTC().Format(time.RFC3339)
	agent := flight.NormalizeAgentSource(ev.Agent)

	switch strings.ToLower(strings.TrimSpace(format)) {
	case "slack":
		return json.Marshal(map[string]any{
			"text": fmt.Sprintf("[Tutela Security Alert] %s (%s): %s", ev.Event, agent, scrubbedReason),
			"blocks": []map[string]any{
				{
					"type": "header",
					"text": map[string]any{
						"type": "plain_text",
						"text": "Tutela Security Alert: " + ev.Event,
					},
				},
				{
					"type": "section",
					"fields": []map[string]any{
						{"type": "mrkdwn", "text": "*Agent:*\n" + agent},
						{"type": "mrkdwn", "text": "*Host:*\n" + host},
						{"type": "mrkdwn", "text": "*Project:*\n`" + ev.Project + "`"},
						{"type": "mrkdwn", "text": "*Reason:*\n" + scrubbedReason},
					},
				},
				{
					"type": "section",
					"text": map[string]any{
						"type": "mrkdwn",
						"text": fmt.Sprintf("*Command / Query:*\n```%s```", scrubbedCmd),
					},
				},
			},
		})

	case "discord":
		return json.Marshal(map[string]any{
			"embeds": []map[string]any{
				{
					"title":       "Tutela Security Alert: " + ev.Event,
					"description": scrubbedReason,
					"color":       15158332,
					"timestamp":   ts,
					"fields": []map[string]any{
						{"name": "Agent", "value": agent, "inline": true},
						{"name": "Host", "value": host, "inline": true},
						{"name": "Project", "value": ev.Project, "inline": false},
						{"name": "Command / Query", "value": "`" + scrubbedCmd + "`", "inline": false},
					},
				},
			},
		})

	default:
		return json.Marshal(map[string]any{
			"event":         ev.Event,
			"severity":      "critical",
			"agent":         agent,
			"hostname":      host,
			"project":       ev.Project,
			"command":       scrubbedCmd,
			"reason":        scrubbedReason,
			"checkpoint_id": ev.CheckpointID,
			"timestamp_utc": ts,
		})
	}
}
