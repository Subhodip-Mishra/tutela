package snapshot

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/pkg/models"
	"golang.org/x/sync/errgroup"
)

type Manager struct {
	Root string
}

func (m Manager) Create(ctx context.Context, project, label string, cfg config.Config) (models.Checkpoint, []models.SnapshotArtifact, error) {
	root, err := filepath.Abs(m.Root)
	if err != nil {
		return models.Checkpoint{}, nil, fmt.Errorf("resolve checkpoint storage: %w", err)
	}
	m.Root = filepath.Clean(root)
	project, err = filepath.Abs(project)
	if err != nil {
		return models.Checkpoint{}, nil, fmt.Errorf("resolve project directory: %w", err)
	}
	info, err := os.Stat(project)
	if err != nil {
		return models.Checkpoint{}, nil, fmt.Errorf("inspect project directory: %w", err)
	}
	if !info.IsDir() {
		return models.Checkpoint{}, nil, fmt.Errorf("project path %s is not a directory", project)
	}
	id := uuid.NewString()
	created := time.Now().UTC()
	cp := models.Checkpoint{ID: id, Label: label, Project: project, CreatedAt: created}
	tmpDir := filepath.Join(m.Root, ".tmp-"+id)
	finalDir := filepath.Join(m.Root, id)
	if err := os.MkdirAll(m.Root, 0700); err != nil {
		return cp, nil, fmt.Errorf("create checkpoint directory: %w", err)
	}
	if err := os.Mkdir(tmpDir, 0700); err != nil {
		return cp, nil, fmt.Errorf("create temporary checkpoint directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	if cfg.RedisAddress != "" && cfg.RedisRDBPath == "" {
		return cp, nil, errors.New("redis_rdb_path must be configured when redis_address is set")
	}
	type captureResult struct {
		artifact models.SnapshotArtifact
		present  bool
	}
	type captureJob func(context.Context) (models.SnapshotArtifact, bool, error)
	jobs := make([]captureJob, 0, 3+len(cfg.DockerVolumes))
	jobs = append(jobs, func(ctx context.Context) (models.SnapshotArtifact, bool, error) {
		if _, err := captureShadowGit(ctx, project, id, cfg); err != nil {
			return models.SnapshotArtifact{}, false, err
		}
		return models.SnapshotArtifact{}, false, nil
	})
	codePath := filepath.Join(tmpDir, "project.tar.gz")
	jobs = append(jobs, func(ctx context.Context) (models.SnapshotArtifact, bool, error) {
		hash, err := archiveProject(ctx, project, codePath, cfg)
		if err != nil {
			return models.SnapshotArtifact{}, false, err
		}
		return models.SnapshotArtifact{CheckpointID: id, Kind: "project", Path: filepath.Join(finalDir, "project.tar.gz"), SHA256: hash}, true, nil
	})
	envPath := filepath.Join(tmpDir, "environment.enc")
	keyPath := filepath.Join(filepath.Dir(m.Root), "environment.key")
	jobs = append(jobs, func(ctx context.Context) (models.SnapshotArtifact, bool, error) {
		hasEnv, hash, err := encryptEnvironment(ctx, project, cfg.EnvFiles, keyPath, envPath)
		if err != nil || !hasEnv {
			return models.SnapshotArtifact{}, hasEnv, err
		}
		return models.SnapshotArtifact{CheckpointID: id, Kind: "environment", Path: filepath.Join(finalDir, "environment.enc"), SHA256: hash}, true, nil
	})
	if cfg.PostgresURL != "" {
		path := filepath.Join(tmpDir, "postgres.dump")
		jobs = append(jobs, func(parent context.Context) (models.SnapshotArtifact, bool, error) {
			ctx, cancel := snapshotTimeoutContext(parent, cfg)
			defer cancel()
			if err := DumpPostgres(ctx, cfg.PostgresURL, path); err != nil {
				return models.SnapshotArtifact{}, false, fmt.Errorf("capture PostgreSQL snapshot: %w", err)
			}
			hash, err := fileSHA256(path)
			if err != nil {
				return models.SnapshotArtifact{}, false, err
			}
			return models.SnapshotArtifact{CheckpointID: id, Kind: "postgres", Path: filepath.Join(finalDir, "postgres.dump"), SHA256: hash}, true, nil
		})
	}
	if cfg.RedisAddress != "" {
		path := filepath.Join(tmpDir, "redis.rdb")
		jobs = append(jobs, func(parent context.Context) (models.SnapshotArtifact, bool, error) {
			ctx, cancel := snapshotTimeoutContext(parent, cfg)
			defer cancel()
			hash, err := SnapshotRedisRDB(ctx, cfg.RedisAddress, cfg.RedisRDBPath, path)
			if err != nil {
				return models.SnapshotArtifact{}, false, fmt.Errorf("capture Redis snapshot: %w", err)
			}
			return models.SnapshotArtifact{CheckpointID: id, Kind: "redis-rdb", Path: filepath.Join(finalDir, "redis.rdb"), SHA256: hash}, true, nil
		})
	}
	for _, volume := range cfg.DockerVolumes {
		path := filepath.Join(tmpDir, "docker-volume-"+shortHash(volume)+".tar")
		jobs = append(jobs, func(parent context.Context) (models.SnapshotArtifact, bool, error) {
			ctx, cancel := snapshotTimeoutContext(parent, cfg)
			defer cancel()
			hash, err := SnapshotDockerVolume(ctx, volume, cfg.DockerHelperImage, path)
			if err != nil {
				return models.SnapshotArtifact{}, false, fmt.Errorf("capture Docker volume %s: %w", volume, err)
			}
			kind := "docker-volume:" + base64.RawURLEncoding.EncodeToString([]byte(volume))
			return models.SnapshotArtifact{CheckpointID: id, Kind: kind, Path: filepath.Join(finalDir, filepath.Base(path)), SHA256: hash}, true, nil
		})
	}
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(8)
	captured := make([]captureResult, len(jobs))
	for i, job := range jobs {
		i, job := i, job
		group.Go(func() error {
			artifact, present, err := job(groupCtx)
			if err != nil {
				return err
			}
			captured[i] = captureResult{artifact: artifact, present: present}
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return cp, nil, err
	}
	artifacts := make([]models.SnapshotArtifact, 0, len(captured))
	for _, result := range captured {
		if result.present {
			artifacts = append(artifacts, result.artifact)
		}
	}
	if err := os.Rename(tmpDir, finalDir); err != nil {
		return cp, nil, fmt.Errorf("finalize checkpoint directory: %w", err)
	}
	return cp, artifacts, nil
}

func snapshotTimeoutContext(ctx context.Context, cfg config.Config) (context.Context, context.CancelFunc) {
	seconds := cfg.SnapshotTimeoutSeconds
	if seconds <= 0 {
		seconds = config.Defaults().SnapshotTimeoutSeconds
	}
	return context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
}

func (m Manager) Restore(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact, target string, cfg config.Config) error {
	return m.restoreScope(ctx, cp, artifacts, target, cfg, ScopeAll, false)
}

func (m Manager) RestoreClean(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact, target string, cfg config.Config) error {
	return m.restoreScope(ctx, cp, artifacts, target, cfg, ScopeAll, true)
}

func (m Manager) restoreScope(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact, target string, cfg config.Config, scope string, clean bool) error {
	root, err := filepath.Abs(m.Root)
	if err != nil {
		return fmt.Errorf("resolve checkpoint storage: %w", err)
	}
	m.Root = filepath.Clean(root)
	target, err = filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve restore directory: %w", err)
	}
	if filepath.Clean(cp.Project) != filepath.Clean(target) {
		return errors.New("checkpoint belongs to a different project directory")
	}
	selected, err := selectArtifactsForScope(artifacts, scope)
	if err != nil {
		return err
	}
	if err := validateSelectedArtifacts(m.Root, selected, cfg, scope, false); err != nil {
		return err
	}
	for pass := 0; pass < 2; pass++ {
		for _, artifact := range selected {
			databaseArtifact := artifact.Kind == "postgres" || strings.HasPrefix(artifact.Kind, "docker-volume:")
			if pass == 0 && !databaseArtifact || pass == 1 && databaseArtifact {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			path := artifact.Path
			switch artifact.Kind {
			case "project":
				if err := extractGzipTar(path, target); err != nil {
					return err
				}
			case "environment":
				if err := decryptEnvironment(path, filepath.Join(filepath.Dir(m.Root), "environment.key"), target); err != nil {
					return err
				}
			case "postgres":
				if cfg.Environment == "prod" {
					return errors.New("refusing to restore PostgreSQL while project environment is marked prod")
				}
				if err := RestorePostgres(ctx, cfg.PostgresURL, path, true); err != nil {
					return err
				}
			default:
				if strings.HasPrefix(artifact.Kind, "docker-volume:") {
					encoded := strings.TrimPrefix(artifact.Kind, "docker-volume:")
					volumeBytes, err := base64.RawURLEncoding.DecodeString(encoded)
					if err != nil {
						return fmt.Errorf("invalid Docker volume artifact kind: %w", err)
					}
					volume := string(volumeBytes)
					if !contains(cfg.DockerVolumes, volume) {
						return fmt.Errorf("Docker volume %q from checkpoint is not configured for this project", volume)
					}
					if cfg.Environment == "prod" {
						return errors.New("refusing to restore Docker volumes while project environment is marked prod")
					}
					if err := RestoreDockerVolume(ctx, volume, cfg.DockerHelperImage, path); err != nil {
						return err
					}
				} else {
					return fmt.Errorf("unsupported checkpoint artifact kind %q", artifact.Kind)
				}
			}
		}
	}
	if clean && scope != ScopeDB {
		manifest, err := checkpointManifest(selected, filepath.Join(filepath.Dir(m.Root), "environment.key"))
		if err != nil {
			return err
		}
		if err := removeUntrackedFiles(ctx, target, manifest, cfg, scope); err != nil {
			return fmt.Errorf("remove files created after checkpoint: %w", err)
		}
	}
	return nil
}

type FileChange struct {
	Path   string
	Status string
}

func (m Manager) Diff(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact, project string, cfg config.Config) ([]FileChange, error) {
	root, err := filepath.Abs(m.Root)
	if err != nil {
		return nil, fmt.Errorf("resolve checkpoint storage: %w", err)
	}
	for _, artifact := range artifacts {
		path, err := filepath.Abs(artifact.Path)
		if err != nil {
			return nil, fmt.Errorf("resolve artifact path: %w", err)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("artifact path escapes checkpoint storage: %s", artifact.Path)
		}
		hash, err := fileSHA256(path)
		if err != nil {
			return nil, err
		}
		if hash != artifact.SHA256 {
			return nil, fmt.Errorf("checkpoint artifact checksum mismatch: %s", artifact.Kind)
		}
	}
	expected, err := checkpointManifest(artifacts, filepath.Join(filepath.Dir(m.Root), "environment.key"))
	if err != nil {
		return nil, err
	}
	current, err := projectManifest(ctx, project, cfg)
	if err != nil {
		return nil, err
	}
	paths := make(map[string]struct{}, len(expected)+len(current))
	for path := range expected {
		paths[path] = struct{}{}
	}
	for path := range current {
		paths[path] = struct{}{}
	}
	var changes []FileChange
	for path := range paths {
		oldHash, had := expected[path]
		newHash, has := current[path]
		switch {
		case !had && has:
			changes = append(changes, FileChange{Path: path, Status: "added"})
		case had && !has:
			changes = append(changes, FileChange{Path: path, Status: "deleted"})
		case oldHash != newHash:
			changes = append(changes, FileChange{Path: path, Status: "modified"})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, nil
}

func checkpointManifest(artifacts []models.SnapshotArtifact, keyPath string) (map[string]string, error) {
	manifest := make(map[string]string)
	for _, artifact := range artifacts {
		switch artifact.Kind {
		case "project":
			files, err := archiveManifest(artifact.Path)
			if err != nil {
				return nil, err
			}
			for path, hash := range files {
				manifest[path] = hash
			}
		case "environment":
			data, err := os.ReadFile(artifact.Path)
			if err != nil {
				return nil, fmt.Errorf("read encrypted environment artifact: %w", err)
			}
			plain, err := decryptEnvironmentData(data, keyPath)
			if err != nil {
				return nil, err
			}
			files, err := tarManifest(bytes.NewReader(plain))
			if err != nil {
				return nil, err
			}
			for path, hash := range files {
				manifest[path] = hash
			}
		}
	}
	return manifest, nil
}

func archiveManifest(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open project archive: %w", err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return nil, fmt.Errorf("read project archive: %w", err)
	}
	defer gz.Close()
	return tarManifest(gz)
}

func tarManifest(reader io.Reader) (map[string]string, error) {
	result := make(map[string]string)
	tr := tar.NewReader(reader)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return result, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read checkpoint archive: %w", err)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		hash := sha256.New()
		if _, err := io.CopyN(hash, tr, header.Size); err != nil {
			return nil, fmt.Errorf("hash checkpoint file %s: %w", header.Name, err)
		}
		result[filepath.ToSlash(header.Name)] = hex.EncodeToString(hash.Sum(nil))
	}
}

func projectManifest(ctx context.Context, project string, cfg config.Config) (map[string]string, error) {
	type manifestFile struct{ path, rel string }
	files := make([]manifestFile, 0)
	err := filepath.WalkDir(project, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == project {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(project, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if excludedPath(rel, cfg.Exclude) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		files = append(files, manifestFile{path: path, rel: rel})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("enumerate project files: %w", err)
	}
	hashes := make([]string, len(files))
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(8)
	for i, file := range files {
		i, file := i, file
		group.Go(func() error {
			if err := groupCtx.Err(); err != nil {
				return err
			}
			hash, err := fileSHA256(file.path)
			if err != nil {
				return fmt.Errorf("hash project file %s: %w", file.rel, err)
			}
			hashes[i] = hash
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, fmt.Errorf("hash project files: %w", err)
	}
	result := make(map[string]string, len(files))
	for i, file := range files {
		result[file.rel] = hashes[i]
	}
	return result, nil
}

func removeUntrackedFiles(ctx context.Context, project string, expected map[string]string, cfg config.Config, scope string) error {
	var remove []string
	err := filepath.WalkDir(project, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == project {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(project, path)
		if err != nil {
			return err
		}
		slash := filepath.ToSlash(rel)
		if excludedPath(slash, cfg.Exclude) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		isEnv := matchesAny(filepath.Base(path), cfg.EnvFiles)
		if scope == ScopeCode && isEnv {
			return nil
		}
		if scope == ScopeEnv && !isEnv {
			return nil
		}
		if _, ok := expected[slash]; !ok {
			remove = append(remove, path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, path := range remove {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return nil
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func shortHash(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:8])
}

type archiveEntry struct {
	path string
	name string
	info os.FileInfo
	dir  bool
}

func archiveProject(ctx context.Context, project, outPath string, cfg config.Config) (string, error) {
	entries := make([]archiveEntry, 0)
	err := filepath.WalkDir(project, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == project {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(project, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if excludedPath(rel, cfg.Exclude) || matchesAny(filepath.Base(path), cfg.EnvFiles) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			entries = append(entries, archiveEntry{path: path, name: rel + "/", info: info, dir: true})
			return nil
		}
		if info.Mode().IsRegular() {
			entries = append(entries, archiveEntry{path: path, name: rel, info: info})
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("collect project files: %w", err)
	}
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", fmt.Errorf("create project archive: %w", err)
	}
	hash := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(out, hash))
	tw := tar.NewWriter(gz)
	err = writeArchiveEntries(ctx, entries, tw)
	if err == nil {
		err = tw.Close()
	} else {
		_ = tw.Close()
	}
	if closeErr := gz.Close(); err == nil {
		err = closeErr
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(outPath)
		return "", fmt.Errorf("create project archive: %w", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func writeArchiveEntries(ctx context.Context, entries []archiveEntry, tw *tar.Writer) (retErr error) {
	type fileResult struct {
		index   int
		reader  *io.PipeReader
		release chan struct{}
		err     error
	}
	parent, cancel := context.WithCancel(ctx)
	group, groupCtx := errgroup.WithContext(parent)
	group.SetLimit(8)
	results := make(chan fileResult, 8)
	pending := make(map[int]fileResult)
	launchDone := make(chan struct{})
	go func() {
		defer close(launchDone)
		for index, entry := range entries {
			if entry.dir {
				continue
			}
			index, entry := index, entry
			group.Go(func() error {
				file, err := os.Open(entry.path)
				if err != nil {
					select {
					case results <- fileResult{index: index, err: err}:
					case <-groupCtx.Done():
					}
					return fmt.Errorf("open project file %s: %w", entry.name, err)
				}
				reader, writer := io.Pipe()
				release := make(chan struct{})
				select {
				case results <- fileResult{index: index, reader: reader, release: release}:
				case <-groupCtx.Done():
					_ = reader.Close()
					_ = writer.CloseWithError(groupCtx.Err())
					_ = file.Close()
					return groupCtx.Err()
				}
				stopCancel := context.AfterFunc(groupCtx, func() {
					_ = writer.CloseWithError(groupCtx.Err())
					_ = reader.CloseWithError(groupCtx.Err())
				})
				_, copyErr := io.Copy(writer, file)
				closeErr := file.Close()
				if copyErr == nil {
					copyErr = closeErr
				}
				_ = writer.CloseWithError(copyErr)
				stopCancel()
				if copyErr != nil {
					return fmt.Errorf("stream project file %s: %w", entry.name, copyErr)
				}
				select {
				case <-release:
					return nil
				case <-groupCtx.Done():
					return groupCtx.Err()
				}
			})
		}
	}()
	defer func() {
		cancel()
		for _, result := range pending {
			if result.reader != nil {
				_ = result.reader.Close()
			}
			if result.release != nil {
				close(result.release)
			}
		}
		for {
			select {
			case result := <-results:
				if result.reader != nil {
					_ = result.reader.Close()
				}
				if result.release != nil {
					close(result.release)
				}
			default:
				goto drained
			}
		}
	drained:
		<-launchDone
		if err := group.Wait(); retErr == nil && err != nil {
			retErr = err
		}
	}()
	for index, entry := range entries {
		if entry.dir {
			header, err := tar.FileInfoHeader(entry.info, "")
			if err != nil {
				return err
			}
			header.Name = entry.name
			if err := tw.WriteHeader(header); err != nil {
				return err
			}
			continue
		}
		result, ok := pending[index]
		for !ok {
			select {
			case result = <-results:
				if result.err != nil {
					return fmt.Errorf("read project file %s: %w", entry.name, result.err)
				}
				pending[result.index] = result
			case <-groupCtx.Done():
				return groupCtx.Err()
			}
			result, ok = pending[index]
		}
		delete(pending, index)
		header, err := tar.FileInfoHeader(entry.info, "")
		if err != nil {
			return err
		}
		header.Name = entry.name
		if err := tw.WriteHeader(header); err != nil {
			_ = result.reader.Close()
			close(result.release)
			return err
		}
		if _, err := io.Copy(tw, result.reader); err != nil {
			_ = result.reader.Close()
			close(result.release)
			return fmt.Errorf("write project file %s: %w", entry.name, err)
		}
		if err := result.reader.Close(); err != nil {
			close(result.release)
			return fmt.Errorf("close project file stream %s: %w", entry.name, err)
		}
		close(result.release)
	}
	return nil
}

func extractGzipTar(path, target string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open project archive: %w", err)
	}
	defer file.Close()
	gz, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("read project archive: %w", err)
	}
	defer gz.Close()
	return extractTar(gz, target)
}

func excludedPath(rel string, patterns []string) bool {
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == ".tutela" {
			return true
		}
		if matchesAny(part, patterns) {
			return true
		}
	}
	return false
}

func matchesAny(name string, patterns []string) bool {
	for _, pattern := range patterns {
		if matched, _ := filepath.Match(pattern, name); matched {
			return true
		}
		if pattern == name {
			return true
		}
	}
	return false
}

func fileSHA256(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open checkpoint artifact: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", fmt.Errorf("hash checkpoint artifact: %w", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
