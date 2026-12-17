package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const FileName = ".tutela.yml"

type Config struct {
	Version                int      `yaml:"version"`
	Environment            string   `yaml:"environment"`
	Exclude                []string `yaml:"exclude"`
	EnvFiles               []string `yaml:"env_files"`
	PostgresURL            string   `yaml:"postgres_url"`
	RedisAddress           string   `yaml:"redis_address"`
	RedisRDBPath           string   `yaml:"redis_rdb_path"`
	DockerVolumes          []string `yaml:"docker_volumes"`
	DockerHelperImage      string   `yaml:"docker_helper_image"`
	MaxCheckpoints         int      `yaml:"max_checkpoints"`
	SnapshotTimeoutSeconds int      `yaml:"snapshot_timeout_seconds"`
	Snow                   bool     `yaml:"snow"`
	InteractivePrompt      bool     `yaml:"interactive_prompt"`
}

func Defaults() Config {
	return Config{
		Version:                1,
		Environment:            "local",
		Exclude:                []string{".git", ".tutela", ".tutela.yml", ".safeguard", ".safeguard.yml", "node_modules", "vendor", "dist", "build"},
		EnvFiles:               []string{".env", ".env.*"},
		DockerHelperImage:      "busybox:1.36",
		MaxCheckpoints:         50,
		SnapshotTimeoutSeconds: 30,
		Snow:                   true,
		InteractivePrompt:      true,
	}
}

func Load(project string) (Config, error) {
	path := filepath.Join(project, FileName)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		legacyPath := filepath.Join(project, ".safeguard.yml")
		data, err = os.ReadFile(legacyPath)
		if errors.Is(err, os.ErrNotExist) {
			return Defaults(), nil
		}
		path = legacyPath
	}
	if err != nil {
		return Config{}, fmt.Errorf("read project config: %w", err)
	}
	cfg := Defaults()
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Version != 1 {
		return Config{}, fmt.Errorf("unsupported %s version %d", FileName, cfg.Version)
	}
	if cfg.MaxCheckpoints < 0 {
		return Config{}, errors.New("max_checkpoints must not be negative")
	}
	if cfg.MaxCheckpoints == 0 {
		cfg.MaxCheckpoints = Defaults().MaxCheckpoints
	}
	if cfg.SnapshotTimeoutSeconds < 0 {
		return Config{}, errors.New("snapshot_timeout_seconds must not be negative")
	}
	if cfg.SnapshotTimeoutSeconds == 0 {
		cfg.SnapshotTimeoutSeconds = Defaults().SnapshotTimeoutSeconds
	}
	cfg.PostgresURL, err = expandEnvironmentReference(cfg.PostgresURL)
	if err != nil {
		return Config{}, fmt.Errorf("resolve postgres_url: %w", err)
	}
	cfg.RedisAddress, err = expandEnvironmentReference(cfg.RedisAddress)
	if err != nil {
		return Config{}, fmt.Errorf("resolve redis_address: %w", err)
	}
	switch cfg.Environment {
	case "local", "docker", "cloud", "prod":
	default:
		return Config{}, fmt.Errorf("invalid environment %q (expected local, docker, cloud, or prod)", cfg.Environment)
	}
	return cfg, nil
}

func expandEnvironmentReference(value string) (string, error) {
	name := ""
	switch {
	case strings.HasPrefix(value, "env:"):
		name = strings.TrimPrefix(value, "env:")
	case strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}"):
		name = strings.TrimSuffix(strings.TrimPrefix(value, "${"), "}")
	case strings.HasPrefix(value, "$"):
		name = strings.TrimPrefix(value, "$")
	default:
		return value, nil
	}
	if name == "" {
		return "", errors.New("environment variable reference is empty")
	}
	resolved, ok := os.LookupEnv(name)
	if !ok || resolved == "" {
		return "", fmt.Errorf("environment variable %s is not set", name)
	}
	return resolved, nil
}

func WriteDefault(project string) error {
	path := filepath.Join(project, FileName)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check project config: %w", err)
	}
	data, err := yaml.Marshal(Defaults())
	if err != nil {
		return fmt.Errorf("encode project config: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists", path)
		}
		return fmt.Errorf("create project config: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write project config: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close project config: %w", err)
	}
	return nil
}
