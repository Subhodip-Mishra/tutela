package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/subhodip/tutela/pkg/models"
)

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create state directory: %w", err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, fmt.Errorf("open state database: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		db.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		db.Close()
		return nil, fmt.Errorf("restrict state database permissions: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Health(ctx context.Context) error {
	var result string
	if err := s.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("SQLite quick_check: %s", result)
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS checkpoints (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  project TEXT NOT NULL,
  created_at TEXT NOT NULL,
  pinned INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS artifacts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  checkpoint_id TEXT NOT NULL REFERENCES checkpoints(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  path TEXT NOT NULL,
  sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  details TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS checkpoints_project_created ON checkpoints(project, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_created ON audit_events(created_at DESC);
`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("initialize state database: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `ALTER TABLE checkpoints ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0`); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return fmt.Errorf("add checkpoint pin state: %w", err)
		}
	}
	return nil
}

func (s *Store) CreateCheckpoint(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin checkpoint transaction: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO checkpoints(id,label,project,created_at) VALUES(?,?,?,?)`,
		cp.ID, cp.Label, cp.Project, cp.CreatedAt.UTC().Format(time.RFC3339Nano)); err != nil {
		return fmt.Errorf("save checkpoint: %w", err)
	}
	for _, artifact := range artifacts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO artifacts(checkpoint_id,kind,path,sha256) VALUES(?,?,?,?)`,
			cp.ID, artifact.Kind, artifact.Path, artifact.SHA256); err != nil {
			return fmt.Errorf("save checkpoint artifact: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(created_at,action,actor,details) VALUES(?,?,?,?)`,
		cp.CreatedAt.UTC().Format(time.RFC3339Nano), "checkpoint.create", "cli", cp.ID+" "+cp.Label); err != nil {
		return fmt.Errorf("audit checkpoint: %w", err)
	}
	return tx.Commit()
}

func (s *Store) ListCheckpoints(ctx context.Context, project string) ([]models.Checkpoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,label,project,created_at,pinned FROM checkpoints WHERE project=? ORDER BY created_at DESC, rowid DESC`, project)
	if err != nil {
		return nil, fmt.Errorf("list checkpoints: %w", err)
	}
	defer rows.Close()
	var result []models.Checkpoint
	for rows.Next() {
		var cp models.Checkpoint
		var created string
		if err := rows.Scan(&cp.ID, &cp.Label, &cp.Project, &created, &cp.Pinned); err != nil {
			return nil, fmt.Errorf("read checkpoint: %w", err)
		}
		cp.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, fmt.Errorf("parse checkpoint time: %w", err)
		}
		result = append(result, cp)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate checkpoints: %w", err)
	}
	return result, nil
}

// ResolveCheckpoint resolves a newest-first row number, a unique ID prefix,
// or a full checkpoint ID for the given project.
func (s *Store) ResolveCheckpoint(ctx context.Context, project, reference string) (models.Checkpoint, error) {
	reference = strings.TrimSpace(reference)
	reference = strings.TrimPrefix(reference, "#")
	if reference == "" {
		return models.Checkpoint{}, fmt.Errorf("checkpoint reference cannot be empty")
	}
	checkpoints, err := s.ListCheckpoints(ctx, project)
	if err != nil {
		return models.Checkpoint{}, err
	}
	if row, parseErr := strconv.Atoi(reference); parseErr == nil {
		if row < 1 || row > len(checkpoints) {
			return models.Checkpoint{}, fmt.Errorf("checkpoint row %d does not exist", row)
		}
		return checkpoints[row-1], nil
	}
	needle := strings.ToLower(reference)
	var matches []models.Checkpoint
	for _, cp := range checkpoints {
		if strings.HasPrefix(strings.ToLower(cp.ID), needle) {
			matches = append(matches, cp)
		}
	}
	if len(matches) == 0 {
		return models.Checkpoint{}, fmt.Errorf("no checkpoint matches %q", reference)
	}
	if len(matches) > 1 {
		return models.Checkpoint{}, fmt.Errorf("checkpoint ID %q is ambiguous; use more characters", reference)
	}
	return matches[0], nil
}

func (s *Store) GetCheckpoint(ctx context.Context, id, project string) (models.Checkpoint, []models.SnapshotArtifact, error) {
	var cp models.Checkpoint
	var created string
	err := s.db.QueryRowContext(ctx, `SELECT id,label,project,created_at,pinned FROM checkpoints WHERE id=? AND project=?`, id, project).
		Scan(&cp.ID, &cp.Label, &cp.Project, &created, &cp.Pinned)
	if err != nil {
		return cp, nil, fmt.Errorf("find checkpoint %q: %w", id, err)
	}

	cp.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
	if err != nil {
		return cp, nil, fmt.Errorf("parse checkpoint time: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,checkpoint_id,kind,path,sha256 FROM artifacts WHERE checkpoint_id=? ORDER BY id`, id)
	if err != nil {
		return cp, nil, fmt.Errorf("list checkpoint artifacts: %w", err)
	}
	defer rows.Close()
	var artifacts []models.SnapshotArtifact
	for rows.Next() {
		var a models.SnapshotArtifact
		if err := rows.Scan(&a.ID, &a.CheckpointID, &a.Kind, &a.Path, &a.SHA256); err != nil {
			return cp, nil, fmt.Errorf("read checkpoint artifact: %w", err)
		}
		artifacts = append(artifacts, a)
	}
	if err := rows.Err(); err != nil {
		return cp, nil, fmt.Errorf("iterate checkpoint artifacts: %w", err)
	}
	return cp, artifacts, nil
}

func (s *Store) SetPinned(ctx context.Context, id, project string, pinned bool) error {
	result, err := s.db.ExecContext(ctx, `UPDATE checkpoints SET pinned=? WHERE id=? AND project=?`, pinned, id, project)
	if err != nil {
		return fmt.Errorf("update checkpoint pin state: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check checkpoint pin update: %w", err)
	}
	if changed == 0 {
		return fmt.Errorf("checkpoint %q was not found", id)
	}
	return nil
}

func (s *Store) PruneCheckpoints(ctx context.Context, project string, max int, protectID string) ([]string, error) {
	if max <= 0 {
		return nil, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin checkpoint pruning: %w", err)
	}
	defer tx.Rollback()
	var pinned int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM checkpoints WHERE project=? AND pinned=1`, project).Scan(&pinned); err != nil {
		return nil, fmt.Errorf("count pinned checkpoints: %w", err)
	}
	var newestID string
	err = tx.QueryRowContext(ctx, `SELECT id FROM checkpoints WHERE project=? ORDER BY created_at DESC, rowid DESC LIMIT 1`, project).Scan(&newestID)
	if err != nil && err != sql.ErrNoRows {
		return nil, fmt.Errorf("find newest checkpoint: %w", err)
	}
	keepOlder := max - pinned - 1
	if protectID != "" && protectID != newestID {
		var protected int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM checkpoints WHERE project=? AND id=? AND pinned=0`, project, protectID).Scan(&protected); err != nil {
			return nil, fmt.Errorf("inspect protected checkpoint: %w", err)
		}
		keepOlder -= protected
	}
	if keepOlder < 0 {
		keepOlder = 0
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM checkpoints WHERE project=? AND pinned=0 AND id<>? AND (?='' OR id<>?) ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?`,
		project, newestID, protectID, protectID, keepOlder)
	if err != nil {
		return nil, fmt.Errorf("find checkpoints to prune: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read checkpoint to prune: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("finish checkpoint pruning query: %w", err)
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `DELETE FROM checkpoints WHERE id=?`, id); err != nil {
			return nil, fmt.Errorf("delete pruned checkpoint %s: %w", id, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit checkpoint pruning: %w", err)
	}
	return ids, nil
}

func (s *Store) Audit(ctx context.Context, action, actor, details string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_events(created_at,action,actor,details) VALUES(?,?,?,?)`,
		time.Now().UTC().Format(time.RFC3339Nano), action, actor, details)
	if err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}

func (s *Store) RecentAudit(ctx context.Context, limit int) ([]models.AuditEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,created_at,action,actor,details FROM audit_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	var events []models.AuditEvent
	for rows.Next() {
		var e models.AuditEvent
		var created string
		if err := rows.Scan(&e.ID, &created, &e.Action, &e.Actor, &e.Details); err != nil {
			return nil, fmt.Errorf("read audit event: %w", err)
		}
		e.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
		if err != nil {
			return nil, fmt.Errorf("parse audit time: %w", err)
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
