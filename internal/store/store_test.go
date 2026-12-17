package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/subhodip/tutela/pkg/models"
)

func TestCheckpointAndAuditPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cp := models.Checkpoint{
		ID: "checkpoint-1", Label: "test", Project: filepath.Clean(t.TempDir()),
		CreatedAt: time.Now().UTC(),
	}
	artifacts := []models.SnapshotArtifact{{
		CheckpointID: cp.ID, Kind: "project", Path: filepath.Join(t.TempDir(), "project.tar.gz"), SHA256: "hash",
	}}
	if err := db.CreateCheckpoint(context.Background(), cp, artifacts); err != nil {
		t.Fatal(err)
	}
	checkpoints, err := db.ListCheckpoints(context.Background(), cp.Project)
	if err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 1 || checkpoints[0].ID != cp.ID {
		t.Fatalf("unexpected checkpoints: %#v", checkpoints)
	}
	_, loadedArtifacts, err := db.GetCheckpoint(context.Background(), cp.ID, cp.Project)
	if err != nil {
		t.Fatal(err)
	}
	if len(loadedArtifacts) != 1 || loadedArtifacts[0].SHA256 != "hash" {
		t.Fatalf("unexpected artifacts: %#v", loadedArtifacts)
	}
	if err := db.Audit(context.Background(), "test.action", "test", "details"); err != nil {
		t.Fatal(err)
	}
	events, err := db.RecentAudit(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != "test.action" {
		t.Fatalf("unexpected audit events: %#v", events)
	}
}

func TestResolveCheckpointByRowNumberAndIDPrefix(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	project := filepath.Clean(t.TempDir())
	created := time.Now().UTC()
	for _, cp := range []models.Checkpoint{
		{ID: "c442ea9f-0000-0000-0000-000000000001", Label: "older", Project: project, CreatedAt: created.Add(-time.Minute)},
		{ID: "a1234567-0000-0000-0000-000000000002", Label: "newest", Project: project, CreatedAt: created},
	} {
		if err := db.CreateCheckpoint(context.Background(), cp, nil); err != nil {
			t.Fatal(err)
		}
	}
	for ref, want := range map[string]string{
		"1":                                    "a1234567-0000-0000-0000-000000000002",
		"2":                                    "c442ea9f-0000-0000-0000-000000000001",
		"#c442ea9":                             "c442ea9f-0000-0000-0000-000000000001",
		"c442ea9f-0000-0000-0000-000000000001": "c442ea9f-0000-0000-0000-000000000001",
	} {
		cp, err := db.ResolveCheckpoint(context.Background(), project, ref)
		if err != nil {
			t.Fatalf("resolve %q: %v", ref, err)
		}
		if cp.ID != want {
			t.Errorf("resolve %q = %s, want %s", ref, cp.ID, want)
		}
	}
	if _, err := db.ResolveCheckpoint(context.Background(), project, "3"); err == nil {
		t.Fatal("out-of-range row selector should fail")
	}
}

func TestPruneCheckpointsPreservesPinnedAndNewest(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	project := filepath.Clean(t.TempDir())
	now := time.Now().UTC()
	for i, id := range []string{"oldest", "middle", "newest"} {
		cp := models.Checkpoint{
			ID: id, Label: id, Project: project, CreatedAt: now.Add(time.Duration(i) * time.Second),
		}
		if err := db.CreateCheckpoint(context.Background(), cp, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetPinned(context.Background(), "oldest", project, true); err != nil {
		t.Fatal(err)
	}
	pruned, err := db.PruneCheckpoints(context.Background(), project, 2, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pruned) != 1 || pruned[0] != "middle" {
		t.Fatalf("unexpected pruned checkpoints: %#v", pruned)
	}
	checkpoints, err := db.ListCheckpoints(context.Background(), project)
	if err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 2 || checkpoints[0].ID != "newest" || checkpoints[1].ID != "oldest" || !checkpoints[1].Pinned {
		t.Fatalf("unexpected retained checkpoints: %#v", checkpoints)
	}
}
