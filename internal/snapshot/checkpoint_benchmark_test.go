package snapshot

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/subhodip/tutela/internal/config"
)

func BenchmarkCreateCheckpoint2000Files(b *testing.B) {
	project := filepath.Join(b.TempDir(), "project")
	if err := os.MkdirAll(project, 0700); err != nil {
		b.Fatal(err)
	}
	payload := []byte("representative source file content for checkpoint archive\n")
	for i := 0; i < 2000; i++ {
		if err := os.WriteFile(filepath.Join(project, fmt.Sprintf("source-%04d.txt", i)), payload, 0600); err != nil {
			b.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("TOKEN=benchmark-secret\n"), 0600); err != nil {
		b.Fatal(err)
	}
	manager := Manager{Root: filepath.Join(b.TempDir(), "state", "checkpoints")}
	cfg := config.Defaults()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := manager.Create(context.Background(), project, "benchmark", cfg); err != nil {
			b.Fatal(err)
		}
	}
}
