package snapshot

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/subhodip/tutela/internal/config"
)

func captureShadowGit(ctx context.Context, project, checkpointID string, cfg config.Config) (bool, error) {
	git, err := exec.LookPath("git")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("locate Git for shadow repository: %w", err)
	}
	tutelaDir := filepath.Join(project, ".tutela")
	if info, err := os.Lstat(tutelaDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("refusing to initialize shadow Git through a .tutela symlink")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("inspect project Tutela directory: %w", err)
	}
	repoDir := filepath.Join(tutelaDir, "shadow-git")
	if err := os.MkdirAll(tutelaDir, 0700); err != nil {
		return false, fmt.Errorf("create project Tutela directory: %w", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "HEAD")); errors.Is(err, os.ErrNotExist) {
		if output, err := exec.CommandContext(ctx, git, "init", "--bare", repoDir).CombinedOutput(); err != nil {
			return false, fmt.Errorf("initialize shadow Git repository: %w: %s", err, strings.TrimSpace(string(output)))
		}
	} else if err != nil {
		return false, fmt.Errorf("inspect shadow Git repository: %w", err)
	}
	gitArgs := []string{"--git-dir=" + repoDir, "--work-tree=" + project, "--literal-pathspecs"}
	run := func(args ...string) error {
		command := exec.CommandContext(ctx, git, append(gitArgs, args...)...)
		if output, err := command.CombinedOutput(); err != nil {
			return fmt.Errorf("run shadow Git command: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return nil
	}
	if err := run("config", "user.name", "Tutela"); err != nil {
		return false, err
	}
	if err := run("config", "user.email", "tutela@localhost"); err != nil {
		return false, err
	}
	tracked := make([]string, 0)
	output, err := exec.CommandContext(ctx, git, append(gitArgs, "ls-files", "-z")...).Output()
	if err != nil {
		return false, fmt.Errorf("list shadow Git files: %w", err)
	}
	for _, path := range strings.Split(string(output), "\x00") {
		if path != "" {
			tracked = append(tracked, path)
		}
	}
	current := make(map[string]struct{})
	err = filepath.WalkDir(project, func(path string, entry os.DirEntry, walkErr error) error {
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
		if info.Mode().IsRegular() {
			current[rel] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("enumerate shadow Git worktree: %w", err)
	}
	allowed := make(map[string]struct{}, len(current))
	pathspecs := make([]string, 0, len(current))
	for path := range current {
		allowed[path] = struct{}{}
		pathspecs = append(pathspecs, path)
	}
	for _, path := range tracked {
		if _, ok := allowed[path]; ok {
			continue
		}
		if _, err := exec.CommandContext(ctx, git, append(gitArgs, "update-index", "--force-remove", "--", path)...).CombinedOutput(); err != nil {
			return false, fmt.Errorf("remove deleted file from shadow Git index: %w", err)
		}
	}
	if len(pathspecs) > 0 {
		args := append([]string{"add", "-f", "-A", "--"}, pathspecs...)
		if err := run(args...); err != nil {
			return false, err
		}
	}
	if err := run("commit", "--allow-empty", "-m", "Tutela checkpoint "+checkpointID); err != nil {
		return false, err
	}
	if err := makeShadowGitObjectsWritable(filepath.Join(repoDir, "objects")); err != nil {
		return false, fmt.Errorf("set Shadow-Git object permissions: %w", err)
	}
	return true, nil
}

func makeShadowGitObjectsWritable(root string) error {
	return filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		return os.Chmod(path, 0600)
	})
}
