package snapshot

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/pkg/models"
)

const (
	ScopeAll  = "all"
	ScopeCode = "code"
	ScopeDB   = "db"
	ScopeEnv  = "env"
)

func ParseRestoreScope(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", ScopeAll:
		return ScopeAll, nil
	case ScopeCode:
		return ScopeCode, nil
	case ScopeDB:
		return ScopeDB, nil
	case ScopeEnv:
		return ScopeEnv, nil
	default:
		return "", fmt.Errorf("invalid --only scope %q (expected code, db, env, or all)", raw)
	}
}

type EnvKeyChange struct {
	File   string
	Key    string
	Status string // added, modified, removed
}

type DBTargetSummary struct {
	Kind   string
	Target string
	Tables []string
	Note   string
}

type DryRunReport struct {
	CheckpointID string
	Label        string
	Scope        string
	Clean        bool
	CodeAdded    []string // files in checkpoint missing on disk (will be restored)
	CodeModified []string // files on disk that differ from checkpoint (will be overwritten)
	CodeDeleted  []string // untracked files removed when --clean is set
	CodeRetained int      // untracked files preserved when --clean is false
	EnvChanges   []EnvKeyChange
	EnvFiles     []string
	DBTargets    []DBTargetSummary
}

func (m Manager) RestoreScope(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact, target string, cfg config.Config, scope string, clean bool) error {
	parsed, err := ParseRestoreScope(scope)
	if err != nil {
		return err
	}
	return m.restoreScope(ctx, cp, artifacts, target, cfg, parsed, clean)
}

func (m Manager) DryRun(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact, project string, cfg config.Config, scope string, clean bool) (DryRunReport, error) {
	parsed, err := ParseRestoreScope(scope)
	if err != nil {
		return DryRunReport{}, err
	}
	report := DryRunReport{
		CheckpointID: cp.ID,
		Label:        cp.Label,
		Scope:        parsed,
		Clean:        clean,
	}

	root, err := filepath.Abs(m.Root)
	if err != nil {
		return report, fmt.Errorf("resolve checkpoint storage: %w", err)
	}
	project, err = filepath.Abs(project)
	if err != nil {
		return report, fmt.Errorf("resolve project directory: %w", err)
	}
	if filepath.Clean(cp.Project) != filepath.Clean(project) {
		return report, errors.New("checkpoint belongs to a different project directory")
	}

	selected, err := selectArtifactsForScope(artifacts, parsed)
	if err != nil {
		return report, err
	}
	if err := validateSelectedArtifacts(root, selected, cfg, parsed, true); err != nil {
		return report, err
	}

	keyPath := filepath.Join(filepath.Dir(root), "environment.key")

	for _, artifact := range selected {
		switch {
		case artifact.Kind == "project":
			expected, err := archiveManifest(artifact.Path)
			if err != nil {
				return report, err
			}
			current, err := projectManifest(ctx, project, cfg)
			if err != nil {
				return report, err
			}
			currentCode := make(map[string]string, len(current))
			for p, h := range current {
				if !matchesAny(filepath.Base(filepath.FromSlash(p)), cfg.EnvFiles) {
					currentCode[p] = h
				}
			}
			seen := make(map[string]struct{}, len(expected)+len(currentCode))
			for p := range expected {
				seen[p] = struct{}{}
			}
			for p := range currentCode {
				seen[p] = struct{}{}
			}
			for p := range seen {
				expHash, inCP := expected[p]
				curHash, onDisk := currentCode[p]
				switch {
				case inCP && !onDisk:
					report.CodeAdded = append(report.CodeAdded, p)
				case inCP && onDisk && expHash != curHash:
					report.CodeModified = append(report.CodeModified, p)
				case !inCP && onDisk:
					if clean {
						report.CodeDeleted = append(report.CodeDeleted, p)
					} else {
						report.CodeRetained++
					}
				}
			}
			sort.Strings(report.CodeAdded)
			sort.Strings(report.CodeModified)
			sort.Strings(report.CodeDeleted)

		case artifact.Kind == "environment":
			envChanges, envFiles, err := diffEnvironmentKeys(artifact.Path, keyPath, project, cfg.EnvFiles)
			if err != nil {
				return report, err
			}
			report.EnvChanges = envChanges
			report.EnvFiles = envFiles

		case artifact.Kind == "postgres":
			dbName := postgresTargetLabel(cfg.PostgresURL)
			tables := inspectPostgresDumpTables(ctx, artifact.Path)
			report.DBTargets = append(report.DBTargets, DBTargetSummary{
				Kind:   "postgres",
				Target: dbName,
				Tables: tables,
				Note:   "atomic schema reset & single-transaction replay",
			})

		case artifact.Kind == "redis-rdb":
			target := cfg.RedisAddress
			if target == "" {
				target = cfg.RedisRDBPath
			}
			if target == "" {
				target = "redis"
			}
			report.DBTargets = append(report.DBTargets, DBTargetSummary{
				Kind:   "redis-rdb",
				Target: target,
				Note:   "manual restore required (live Redis restore is not automated)",
			})

		case strings.HasPrefix(artifact.Kind, "docker-volume:"):
			encoded := strings.TrimPrefix(artifact.Kind, "docker-volume:")
			volBytes, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				return report, fmt.Errorf("invalid Docker volume artifact kind: %w", err)
			}
			report.DBTargets = append(report.DBTargets, DBTargetSummary{
				Kind:   "docker-volume",
				Target: string(volBytes),
				Note:   "overlay volume archive",
			})
		}
	}
	return report, nil
}

func selectArtifactsForScope(artifacts []models.SnapshotArtifact, scope string) ([]models.SnapshotArtifact, error) {
	if scope == ScopeAll {
		return artifacts, nil
	}
	selected := make([]models.SnapshotArtifact, 0, len(artifacts))
	for _, a := range artifacts {
		switch scope {
		case ScopeCode:
			if a.Kind == "project" {
				selected = append(selected, a)
			}
		case ScopeEnv:
			if a.Kind == "environment" {
				selected = append(selected, a)
			}
		case ScopeDB:
			if a.Kind == "postgres" || a.Kind == "redis-rdb" || strings.HasPrefix(a.Kind, "docker-volume:") {
				selected = append(selected, a)
			}
		}
	}
	if len(selected) == 0 {
		switch scope {
		case ScopeDB:
			return nil, errors.New("checkpoint does not contain a PostgreSQL or Docker volume snapshot")
		case ScopeEnv:
			return nil, errors.New("checkpoint does not contain an encrypted environment snapshot")
		case ScopeCode:
			return nil, errors.New("checkpoint does not contain a workspace code snapshot")
		}
	}
	return selected, nil
}

func validateSelectedArtifacts(root string, artifacts []models.SnapshotArtifact, cfg config.Config, scope string, dryRun bool) error {
	for _, artifact := range artifacts {
		switch {
		case artifact.Kind == "redis-rdb":
			if !dryRun && (scope == ScopeAll || scope == ScopeDB) {
				return errors.New("Redis RDB snapshots are captured, but live Redis restore is not automated; stop Redis and restore the RDB using its configured data directory")
			}
		case artifact.Kind == "postgres" && cfg.PostgresURL == "" && !dryRun:
			return errors.New("checkpoint contains PostgreSQL data but postgres_url is not configured")
		case artifact.Kind == "postgres" && cfg.Environment == "prod" && !dryRun:
			return errors.New("refusing to restore PostgreSQL while project environment is marked prod")
		case strings.HasPrefix(artifact.Kind, "docker-volume:") && len(cfg.DockerVolumes) == 0 && !dryRun:
			return errors.New("checkpoint contains Docker volume data but no docker_volumes are configured")
		case strings.HasPrefix(artifact.Kind, "docker-volume:"):
			if !dryRun && cfg.Environment == "prod" {
				return errors.New("refusing to restore Docker volumes while project environment is marked prod")
			}
			encoded := strings.TrimPrefix(artifact.Kind, "docker-volume:")
			volumeBytes, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				return fmt.Errorf("invalid Docker volume artifact kind: %w", err)
			}
			if !dryRun && !contains(cfg.DockerVolumes, string(volumeBytes)) {
				return fmt.Errorf("Docker volume %q from checkpoint is not configured for this project", string(volumeBytes))
			}
		case artifact.Kind != "project" && artifact.Kind != "environment" && artifact.Kind != "postgres":
			return fmt.Errorf("unsupported checkpoint artifact kind %q", artifact.Kind)
		}
	}
	for _, artifact := range artifacts {
		path, err := filepath.Abs(artifact.Path)
		if err != nil {
			return fmt.Errorf("resolve artifact path: %w", err)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("artifact path escapes checkpoint storage: %s", artifact.Path)
		}
		hash, err := fileSHA256(path)
		if err != nil {
			return err
		}
		if hash != artifact.SHA256 {
			return fmt.Errorf("checkpoint artifact checksum mismatch: %s", artifact.Kind)
		}
	}
	return nil
}

func diffEnvironmentKeys(artifactPath, keyPath, project string, patterns []string) ([]EnvKeyChange, []string, error) {
	data, err := os.ReadFile(artifactPath)
	if err != nil {
		return nil, nil, fmt.Errorf("read encrypted environment artifact: %w", err)
	}
	plain, err := decryptEnvironmentData(data, keyPath)
	if err != nil {
		return nil, nil, err
	}

	cpEnv := make(map[string]map[string]string)
	tr := tar.NewReader(bytes.NewReader(plain))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read environment archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(tr, 10<<20))
		if err != nil {
			return nil, nil, err
		}
		cpEnv[filepath.ToSlash(hdr.Name)] = parseEnvKeyValues(content)
	}

	diskEnv := make(map[string]map[string]string)
	_ = filepath.WalkDir(project, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || path == project {
			return nil
		}
		rel, err := filepath.Rel(project, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if entry.IsDir() {
			if excludedPath(rel, []string{".git", ".tutela", "node_modules", "vendor"}) {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || !matchesAny(filepath.Base(path), patterns) {
			return nil
		}
		if raw, err := os.ReadFile(path); err == nil {
			diskEnv[rel] = parseEnvKeyValues(raw)
		}
		return nil
	})

	fileSet := make(map[string]struct{}, len(cpEnv)+len(diskEnv))
	for f := range cpEnv {
		fileSet[f] = struct{}{}
	}
	for f := range diskEnv {
		fileSet[f] = struct{}{}
	}
	files := make([]string, 0, len(fileSet))
	for f := range fileSet {
		files = append(files, f)
	}
	sort.Strings(files)

	var changes []EnvKeyChange
	for _, f := range files {
		want := cpEnv[f]
		have := diskEnv[f]
		keys := make(map[string]struct{}, len(want)+len(have))
		for k := range want {
			keys[k] = struct{}{}
		}
		for k := range have {
			keys[k] = struct{}{}
		}
		keyList := make([]string, 0, len(keys))
		for k := range keys {
			keyList = append(keyList, k)
		}
		sort.Strings(keyList)
		for _, k := range keyList {
			wVal, inCP := want[k]
			hVal, onDisk := have[k]
			switch {
			case inCP && !onDisk:
				changes = append(changes, EnvKeyChange{File: f, Key: k, Status: "added"})
			case inCP && onDisk && wVal != hVal:
				changes = append(changes, EnvKeyChange{File: f, Key: k, Status: "modified"})
			case !inCP && onDisk:
				changes = append(changes, EnvKeyChange{File: f, Key: k, Status: "removed"})
			}
		}
	}
	return changes, files, nil
}

// parseEnvKeyValues hashes values in memory so plaintext secrets are never retained.
func parseEnvKeyValues(data []byte) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		sum := sha256.Sum256([]byte(val))
		result[key] = hex.EncodeToString(sum[:])
	}
	return result
}

func postgresTargetLabel(dsn string) string {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return "postgres"
	}
	db := strings.TrimPrefix(parsed.Path, "/")
	host := parsed.Hostname()
	if db != "" && host != "" {
		return host + "/" + db
	}
	if db != "" {
		return db
	}
	return "postgres"
}

func inspectPostgresDumpTables(ctx context.Context, dumpPath string) []string {
	if pgRestore, err := exec.LookPath("pg_restore"); err == nil {
		listCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		out, listErr := exec.CommandContext(listCtx, pgRestore, "--list", dumpPath).Output()
		cancel()
		if listErr == nil {
			if tables := parsePGRestoreListTables(out); len(tables) > 0 {
				return tables
			}
		}
	}
	data, err := os.ReadFile(dumpPath)
	if err != nil {
		return nil
	}
	if strings.Contains(string(data), "users table exists") {
		return []string{"public.users"}
	}
	return nil
}

func parsePGRestoreListTables(toc []byte) []string {
	seen := make(map[string]struct{})
	var tables []string
	scanner := bufio.NewScanner(bytes.NewReader(toc))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		// pg_restore --list format: <id>; <oid> <classoid> TABLE <schema> <name> <owner>
		for i := 0; i+2 < len(fields); i++ {
			if fields[i] == "TABLE" && fields[i+1] != "DATA" {
				name := fields[i+1] + "." + fields[i+2]
				if _, ok := seen[name]; !ok {
					seen[name] = struct{}{}
					tables = append(tables, name)
				}
				break
			}
		}
	}
	sort.Strings(tables)
	return tables
}
