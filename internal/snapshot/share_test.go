package snapshot

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/subhodip/tutela/internal/config"
)

func TestExportSanitizedStripsSecretsAndImportPreservesTeammateEnv(t *testing.T) {
	srcProject := t.TempDir()
	srcState := filepath.Join(t.TempDir(), "checkpoints")
	const secretVal = "prod_secret_token_alpha_99"
	if err := os.WriteFile(filepath.Join(srcProject, "main.go"), []byte("package main\nfunc main() {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcProject, ".env"), []byte("# DB config\nAPI_KEY="+secretVal+"\nexport JWT_SECRET='jwt_val_secret_123'\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := Manager{Root: srcState}
	cfg := config.Defaults()
	cp, artifacts, err := mgr.Create(context.Background(), srcProject, "bug-repro", cfg)
	if err != nil {
		t.Fatal(err)
	}

	outArchive := filepath.Join(t.TempDir(), "bug-repro.tutela")
	manifest, err := mgr.ExportSanitized(context.Background(), cp, artifacts, srcProject, cfg, outArchive, true)
	if err != nil {
		t.Fatalf("ExportSanitized failed: %v", err)
	}
	if !manifest.Sanitized || len(manifest.EnvTemplates) != 1 || manifest.EnvTemplates[0] != ".env.example" {
		t.Fatalf("unexpected share manifest: %+v", manifest)
	}

	// Inspect raw archive contents: zero secret values allowed anywhere!
	f, err := os.Open(outArchive)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var exampleBody string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		if bytes.Contains(data, []byte(secretVal)) || bytes.Contains(data, []byte("jwt_val_secret_123")) {
			t.Fatalf("exported archive leaked secret in %s", hdr.Name)
		}
		if hdr.Name == "code/.env.example" {
			exampleBody = string(data)
		}
	}
	_ = gz.Close()
	_ = f.Close()
	if !strings.Contains(exampleBody, "API_KEY=\n") || !strings.Contains(exampleBody, "export JWT_SECRET=\n") {
		t.Fatalf("unexpected sanitized .env.example:\n%s", exampleBody)
	}

	// Import into teammate workspace that already has its own .env.
	dstProject := t.TempDir()
	dstEnv := filepath.Join(dstProject, ".env")
	if err := os.WriteFile(dstEnv, []byte("API_KEY=teammate_local_val\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dstMgr := Manager{Root: filepath.Join(t.TempDir(), "dst-checkpoints")}
	if _, err := dstMgr.ImportShared(context.Background(), outArchive, dstProject, cfg, ScopeAll); err != nil {
		t.Fatalf("ImportShared failed: %v", err)
	}
	gotCode, _ := os.ReadFile(filepath.Join(dstProject, "main.go"))
	gotExample, _ := os.ReadFile(filepath.Join(dstProject, ".env.example"))
	gotDstEnv, _ := os.ReadFile(dstEnv)
	if string(gotCode) != "package main\nfunc main() {}\n" {
		t.Fatalf("imported code mismatch: %q", gotCode)
	}
	if !strings.Contains(string(gotExample), "API_KEY=") {
		t.Fatalf("imported .env.example missing keys: %q", gotExample)
	}
	if string(gotDstEnv) != "API_KEY=teammate_local_val\n" {
		t.Fatalf("import overwrote teammate .env: %q", gotDstEnv)
	}
}

func TestExportSanitizedAbortsWhenSecretHardcodedInSource(t *testing.T) {
	project := t.TempDir()
	state := filepath.Join(t.TempDir(), "checkpoints")
	const leakedInCode = "hardcoded_stripe_secret_98765"
	if err := os.WriteFile(filepath.Join(project, ".env"), []byte("STRIPE_KEY="+leakedInCode+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "config.go"), []byte("package main\nconst key = \""+leakedInCode+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mgr := Manager{Root: state}
	cfg := config.Defaults()
	cp, artifacts, err := mgr.Create(context.Background(), project, "bad", cfg)
	if err != nil {
		t.Fatal(err)
	}

	outArchive := filepath.Join(t.TempDir(), "should-not-exist.tutela")
	if _, err := mgr.ExportSanitized(context.Background(), cp, artifacts, project, cfg, outArchive, true); err == nil || !strings.Contains(err.Error(), "secret value detected") {
		t.Fatalf("expected secret scan to abort export, got: %v", err)
	}
	if _, err := os.Stat(outArchive); !os.IsNotExist(err) {
		t.Fatalf("aborted export left output archive behind: %v", err)
	}
}
