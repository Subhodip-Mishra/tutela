package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/client"
)

func SnapshotDockerVolume(ctx context.Context, volume, helperImage, destination string) (hashValue string, retErr error) {
	if volume == "" || helperImage == "" {
		return "", fmt.Errorf("Docker volume and helper image are required")
	}
	docker, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return "", fmt.Errorf("initialize Docker client: %w", err)
	}
	defer func() {
		if err := docker.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close Docker client: %w", err))
		}
	}()
	created, err := docker.ContainerCreate(ctx,
		&container.Config{Image: helperImage, Cmd: []string{"sh", "-c", "while true; do sleep 3600; done"}},
		&container.HostConfig{Mounts: []mount.Mount{{
			Type: mount.TypeVolume, Source: volume, Target: "/tutela-volume", ReadOnly: true,
		}}},
		nil, nil, "")
	if err != nil {
		return "", fmt.Errorf("create temporary volume reader for %s: %w", volume, err)
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := docker.ContainerRemove(cleanupCtx, created.ID, container.RemoveOptions{Force: true}); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary Docker volume reader: %w", err))
		}
	}()
	if err := docker.ContainerStart(ctx, created.ID, container.StartOptions{}); err != nil {
		return "", fmt.Errorf("start temporary volume reader: %w", err)
	}
	reader, _, err := docker.CopyFromContainer(ctx, created.ID, "/tutela-volume")
	if err != nil {
		return "", fmt.Errorf("read Docker volume %s: %w", volume, err)
	}
	defer reader.Close()
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return "", fmt.Errorf("create Docker snapshot directory: %w", err)
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", fmt.Errorf("create Docker volume snapshot: %w", err)
	}
	hash := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, hash), reader)
	closeErr := out.Close()
	if copyErr != nil {
		os.Remove(destination)
		return "", fmt.Errorf("write Docker volume snapshot: %w", copyErr)
	}
	if closeErr != nil {
		os.Remove(destination)
		return "", fmt.Errorf("close Docker volume snapshot: %w", closeErr)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func RestoreDockerVolume(ctx context.Context, volume, helperImage, source string) (retErr error) {
	docker, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return fmt.Errorf("initialize Docker client: %w", err)
	}
	defer func() {
		if err := docker.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close Docker client: %w", err))
		}
	}()
	created, err := docker.ContainerCreate(ctx,
		&container.Config{Image: helperImage, Cmd: []string{"sh", "-c", "while true; do sleep 3600; done"}},
		&container.HostConfig{Mounts: []mount.Mount{{
			Type: mount.TypeVolume, Source: volume, Target: "/tutela-volume",
		}}},
		nil, nil, "")
	if err != nil {
		return fmt.Errorf("create temporary volume restorer for %s: %w", volume, err)
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := docker.ContainerRemove(cleanupCtx, created.ID, container.RemoveOptions{Force: true}); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove temporary Docker volume restorer: %w", err))
		}
	}()
	if err := docker.ContainerStart(ctx, created.ID, container.StartOptions{}); err != nil {
		return fmt.Errorf("start temporary volume restorer: %w", err)
	}
	archive, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open Docker volume snapshot: %w", err)
	}
	defer archive.Close()
	if err := docker.CopyToContainer(ctx, created.ID, "/tutela-volume", archive, container.CopyToContainerOptions{}); err != nil {
		return fmt.Errorf("restore Docker volume %s: %w", volume, err)
	}
	return nil
}
