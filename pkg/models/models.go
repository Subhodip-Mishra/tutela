package models

import "time"

type Checkpoint struct {
	ID        string
	Label     string
	Project   string
	CreatedAt time.Time
	Pinned    bool
}

type SnapshotArtifact struct {
	ID           int64
	CheckpointID string
	Kind         string
	Path         string
	SHA256       string
}

type AuditEvent struct {
	ID        int64
	CreatedAt time.Time
	Action    string
	Actor     string
	Details   string
}

type GuardRule struct {
	Pattern string `yaml:"pattern"`
	Action  string `yaml:"action"`
}
