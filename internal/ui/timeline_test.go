package ui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/subhodip/tutela/pkg/models"
)

func TestTimelineTableAndRestoreConfirmation(t *testing.T) {
	entry := TimelineEntry{
		Checkpoint: models.Checkpoint{ID: "c442ea9f-23aa-4a9b-b124-21f000000000", Label: "test without git", CreatedAt: time.Now().Add(-5 * time.Minute)},
		Artifacts:  []models.SnapshotArtifact{{Kind: "project"}, {Kind: "environment"}},
	}
	model := timelineModel{entries: []TimelineEntry{entry}, workingDirectory: `C:\workspace\demo`}
	view := stripANSI(model.View())
	for _, text := range []string{"Tutela " + Version, "Select a restore point and press Enter to roll back your project.", "#  WHEN", "LABEL", "SHORT ID", "WHAT'S SAVED", "1  5 mins ago", "test without git", "#c442ea9", "Code + .env"} {
		if !strings.Contains(view, text) {
			t.Errorf("timeline table is missing %q:\n%s", text, view)
		}
	}

	updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(timelineModel)
	if !model.confirming || model.selected {
		t.Fatalf("Enter should open confirmation, got %+v", model)
	}
	view = stripANSI(model.View())
	if !strings.Contains(view, "Restore #c442ea9 (test without git)? Code + .env will be replaced. [y/N]") {
		t.Fatalf("confirmation text missing: %s", view)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	model = updated.(timelineModel)
	if model.confirming || model.selected {
		t.Fatalf("n should return to timeline without selecting: %+v", model)
	}
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyEnter})
	model = updated.(timelineModel)
	updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Y'}})
	model = updated.(timelineModel)
	if !model.selected {
		t.Fatal("Y should confirm restore")
	}
}

var ansiSequence = regexp.MustCompile("\\x1b\\[[0-9;]*m")

func stripANSI(value string) string { return ansiSequence.ReplaceAllString(value, "") }

func TestTimelineArtifactSummaryIncludesDatabase(t *testing.T) {
	got := artifactSummary([]models.SnapshotArtifact{{Kind: "project"}, {Kind: "environment"}, {Kind: "postgres"}})
	if got != "Code + .env + DB" {
		t.Fatalf("artifact summary = %q", got)
	}
}

func TestTimelineSelectiveKeysAndDryRunPreview(t *testing.T) {
	entry := TimelineEntry{
		Checkpoint: models.Checkpoint{ID: "c442ea9f-23aa-4a9b-b124-21f000000000", Label: "full-snap", CreatedAt: time.Now().Add(-2 * time.Minute)},
		Artifacts:  []models.SnapshotArtifact{{Kind: "project"}, {Kind: "environment"}, {Kind: "postgres"}},
	}
	previewCalls := 0
	for _, tc := range []struct {
		key   rune
		scope string
	}{
		{'c', "code"},
		{'d', "db"},
		{'e', "env"},
	} {
		model := timelineModel{
			entries: []TimelineEntry{entry},
			scope:   "all",
			previewFn: func(_ models.Checkpoint, scope string) (string, error) {
				previewCalls++
				return "PREVIEW:" + scope, nil
			},
		}
		updated, _ := model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{tc.key}})
		model = updated.(timelineModel)
		if !model.confirming || model.scope != tc.scope {
			t.Fatalf("key %q: got confirming=%t scope=%q, want true %q", tc.key, model.confirming, model.scope, tc.scope)
		}
		updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'p'}})
		model = updated.(timelineModel)
		view := stripANSI(model.View())
		if !strings.Contains(view, "PREVIEW:"+tc.scope) || !strings.Contains(view, "only="+tc.scope) {
			t.Fatalf("key %q preview view mismatch:\n%s", tc.key, view)
		}
		updated, _ = model.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
		model = updated.(timelineModel)
		if !model.selected || model.scope != tc.scope {
			t.Fatalf("key %q confirm failed: %+v", tc.key, model)
		}
	}
	if previewCalls != 3 {
		t.Fatalf("expected 3 preview calls, got %d", previewCalls)
	}
}
