package snapshot

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/subhodip/tutela/internal/config"
	"github.com/subhodip/tutela/pkg/models"
)

const ShareFormatV1 = "tutela-share-v1"

var highConfidenceSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`),
	regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*`),
}

type ShareManifest struct {
	Format       string    `json:"format"`
	CheckpointID string    `json:"checkpoint_id"`
	Label        string    `json:"label"`
	CreatedAt    time.Time `json:"created_at"`
	Sanitized    bool      `json:"sanitized"`
	HasPostgres  bool      `json:"has_postgres"`
	EnvTemplates []string  `json:"env_templates,omitempty"`
}

// SanitizeEnvContent converts .env file bytes into key-only placeholders while
// preserving comments and blank lines.
func SanitizeEnvContent(data []byte) []byte {
	var out strings.Builder
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out.WriteString(line)
			out.WriteByte('\n')
			continue
		}
		prefix := ""
		rest := trimmed
		if strings.HasPrefix(rest, "export ") {
			prefix = "export "
			rest = strings.TrimSpace(strings.TrimPrefix(rest, "export "))
		}
		key, _, ok := strings.Cut(rest, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		out.WriteString(prefix + key + "=\n")
	}
	return []byte(out.String())
}

func envTemplateRelPath(rel string) string {
	slash := filepath.ToSlash(rel)
	dir := filepath.Dir(slash)
	base := filepath.Base(slash)
	exampleName := base + ".example"
	if dir == "." || dir == "" {
		return exampleName
	}
	return filepath.ToSlash(filepath.Join(dir, exampleName))
}

func (m Manager) ExportSanitized(ctx context.Context, cp models.Checkpoint, artifacts []models.SnapshotArtifact, project string, cfg config.Config, outPath string, sanitize bool) (ShareManifest, error) {
	if !sanitize {
		return ShareManifest{}, errors.New("unsanitized snapshot export is disabled; pass --sanitize to strip secrets")
	}
	root, err := filepath.Abs(m.Root)
	if err != nil {
		return ShareManifest{}, fmt.Errorf("resolve checkpoint storage: %w", err)
	}
	m.Root = filepath.Clean(root)
	project, err = filepath.Abs(project)
	if err != nil {
		return ShareManifest{}, fmt.Errorf("resolve project directory: %w", err)
	}
	if filepath.Clean(cp.Project) != filepath.Clean(project) {
		return ShareManifest{}, errors.New("checkpoint belongs to a different project directory")
	}
	for _, artifact := range artifacts {
		p, err := filepath.Abs(artifact.Path)
		if err != nil {
			return ShareManifest{}, fmt.Errorf("resolve artifact path: %w", err)
		}
		rel, err := filepath.Rel(m.Root, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return ShareManifest{}, fmt.Errorf("artifact path escapes checkpoint storage: %s", artifact.Path)
		}
		hash, err := fileSHA256(p)
		if err != nil {
			return ShareManifest{}, err
		}
		if hash != artifact.SHA256 {
			return ShareManifest{}, fmt.Errorf("checkpoint artifact checksum mismatch: %s", artifact.Kind)
		}
	}

	var projectArt, envArt, pgArt *models.SnapshotArtifact
	for i := range artifacts {
		switch artifacts[i].Kind {
		case "project":
			projectArt = &artifacts[i]
		case "environment":
			envArt = &artifacts[i]
		case "postgres":
			pgArt = &artifacts[i]
		}
	}

	// Collect all secret values from encrypted checkpoint env and workspace env
	// so the final secret-scan check catches any leakage anywhere in the bundle.
	secretValues, envExamples, err := collectEnvSecretsAndExamples(envArt, filepath.Join(filepath.Dir(m.Root), "environment.key"), project, cfg.EnvFiles)
	if err != nil {
		return ShareManifest{}, err
	}

	manifest := ShareManifest{
		Format:       ShareFormatV1,
		CheckpointID: cp.ID,
		Label:        cp.Label,
		CreatedAt:    cp.CreatedAt,
		Sanitized:    true,
		HasPostgres:  pgArt != nil,
	}

	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return ShareManifest{}, fmt.Errorf("resolve export output path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0700); err != nil {
		return ShareManifest{}, fmt.Errorf("create export directory: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(absOut), ".tutela-share-*.tmp")
	if err != nil {
		return ShareManifest{}, fmt.Errorf("create temporary export archive: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)

	writtenExamplePaths := make(map[string]struct{}, len(envExamples))
	for _, ex := range envExamples {
		manifest.EnvTemplates = append(manifest.EnvTemplates, ex.relPath)
		writtenExamplePaths[ex.relPath] = struct{}{}
	}
	sort.Strings(manifest.EnvTemplates)

	// 1. Copy workspace code entries while scanning each file for leaked secrets.
	if projectArt != nil {
		if err := copyProjectToShareArchive(ctx, projectArt.Path, tw, writtenExamplePaths, secretValues); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return ShareManifest{}, err
		}
	}

	// 2. Write sanitized key-only .env.example templates and scan them.
	for _, ex := range envExamples {
		if err := scanForSecrets(ex.relPath, ex.content, secretValues); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return ShareManifest{}, err
		}
		hdr := &tar.Header{
			Name:     "code/" + ex.relPath,
			Mode:     0600,
			Size:     int64(len(ex.content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return ShareManifest{}, err
		}
		if _, err := tw.Write(ex.content); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return ShareManifest{}, err
		}
	}

	// 3. Include Postgres custom dump if present.
	if pgArt != nil {
		if err := copyFileToTar(tw, pgArt.Path, "postgres.dump"); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = tmp.Close()
			return ShareManifest{}, err
		}
	}

	// 4. Write manifest JSON last (after EnvTemplates is populated).
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = tmp.Close()
		return ShareManifest{}, err
	}
	if err := scanForSecrets("tutela-manifest.json", manifestBytes, secretValues); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = tmp.Close()
		return ShareManifest{}, err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     "tutela-manifest.json",
		Mode:     0600,
		Size:     int64(len(manifestBytes)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = tmp.Close()
		return ShareManifest{}, err
	}
	if _, err := tw.Write(manifestBytes); err != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = tmp.Close()
		return ShareManifest{}, err
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = tmp.Close()
		return ShareManifest{}, err
	}
	if err := gz.Close(); err != nil {
		_ = tmp.Close()
		return ShareManifest{}, err
	}
	if err := tmp.Close(); err != nil {
		return ShareManifest{}, err
	}
	if err := os.Chmod(tmpPath, 0600); err != nil {
		return ShareManifest{}, err
	}
	if err := os.Rename(tmpPath, absOut); err != nil {
		return ShareManifest{}, fmt.Errorf("finalize export archive %s: %w", absOut, err)
	}
	cleanupTmp = false
	return manifest, nil
}

type sanitizedEnvFile struct {
	relPath string
	content []byte
}

func collectEnvSecretsAndExamples(envArt *models.SnapshotArtifact, keyPath, project string, envPatterns []string) ([]string, []sanitizedEnvFile, error) {
	seenSecrets := make(map[string]struct{})
	var secrets []string
	addSecret := func(raw []byte) {
		for _, val := range extractRawEnvValues(raw) {
			if _, ok := seenSecrets[val]; !ok {
				seenSecrets[val] = struct{}{}
				secrets = append(secrets, val)
			}
		}
	}

	var examples []sanitizedEnvFile
	if envArt != nil {
		enc, err := os.ReadFile(envArt.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("read encrypted environment artifact: %w", err)
		}
		plain, err := decryptEnvironmentData(enc, keyPath)
		if err != nil {
			return nil, nil, err
		}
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
			data, err := io.ReadAll(io.LimitReader(tr, 10<<20))
			if err != nil {
				return nil, nil, err
			}
			addSecret(data)
			examples = append(examples, sanitizedEnvFile{
				relPath: envTemplateRelPath(hdr.Name),
				content: SanitizeEnvContent(data),
			})
		}
	}

	// Also scan current project .env* files in case secrets exist on disk.
	for _, pat := range envPatterns {
		matches, _ := filepath.Glob(filepath.Join(project, pat))
		for _, m := range matches {
			info, err := os.Stat(m)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if data, err := os.ReadFile(m); err == nil {
				addSecret(data)
			}
		}
	}

	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	sort.Slice(examples, func(i, j int) bool { return examples[i].relPath < examples[j].relPath })
	return secrets, examples, nil
}

func extractRawEnvValues(data []byte) []string {
	var vals []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		_, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if val != "" {
			vals = append(vals, val)
		}
	}
	return vals
}

func scanForSecrets(path string, content []byte, envSecrets []string) error {
	text := string(content)
	for _, secret := range envSecrets {
		if len(secret) < 8 {
			continue
		}
		candidates := []string{
			secret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.RawStdEncoding.EncodeToString([]byte(secret)),
			url.QueryEscape(secret),
			url.PathEscape(secret),
		}
		for _, c := range candidates {
			if c != "" && strings.Contains(text, c) {
				return fmt.Errorf("sanitized export aborted: secret value detected in %s", path)
			}
		}
	}
	for _, pat := range highConfidenceSecretPatterns {
		if pat.Match(content) {
			return fmt.Errorf("sanitized export aborted: high-confidence credential pattern detected in %s", path)
		}
	}
	return nil
}

func copyProjectToShareArchive(ctx context.Context, projectTarGz string, tw *tar.Writer, skipRelPaths map[string]struct{}, secrets []string) error {
	f, err := os.Open(projectTarGz)
	if err != nil {
		return fmt.Errorf("open project archive: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("read project archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read project archive entry: %w", err)
		}
		slash := filepath.ToSlash(hdr.Name)
		if _, skip := skipRelPaths[slash]; skip {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			dirHdr := *hdr
			dirHdr.Name = "code/" + strings.TrimPrefix(slash, "./")
			if err := tw.WriteHeader(&dirHdr); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if hdr.Size < 0 || hdr.Size > 1<<30 {
			return fmt.Errorf("invalid archive file size for %q", hdr.Name)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return err
		}
		if err := scanForSecrets(slash, data, secrets); err != nil {
			return err
		}
		fileHdr := &tar.Header{
			Name:     "code/" + strings.TrimPrefix(slash, "./"),
			Mode:     hdr.Mode,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(fileHdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
}

func copyFileToTar(tw *tar.Writer, srcPath, tarName string) error {
	info, err := os.Stat(srcPath)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", srcPath, err)
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open %s: %w", srcPath, err)
	}
	defer f.Close()
	if err := tw.WriteHeader(&tar.Header{
		Name:     tarName,
		Mode:     0600,
		Size:     info.Size(),
		Typeflag: tar.TypeReg,
	}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

func (m Manager) ImportShared(ctx context.Context, archivePath, project string, cfg config.Config, scope string) (ShareManifest, error) {
	parsedScope, err := ParseRestoreScope(scope)
	if err != nil {
		return ShareManifest{}, err
	}
	if parsedScope == ScopeEnv {
		return ShareManifest{}, errors.New("shared .tutela archives are sanitized and contain no .env secrets to import")
	}
	root, err := filepath.Abs(project)
	if err != nil {
		return ShareManifest{}, fmt.Errorf("resolve project directory: %w", err)
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return ShareManifest{}, fmt.Errorf("open shared archive %s: %w", archivePath, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return ShareManifest{}, fmt.Errorf("read shared archive %s: %w", archivePath, err)
	}
	defer gz.Close()

	// Extract code/ to project (if scope allows) and stage postgres.dump if present.
	var manifest ShareManifest
	hasManifest := false
	var dumpPath string
	defer func() {
		if dumpPath != "" {
			_ = os.Remove(dumpPath)
		}
	}()

	var codeBuf bytes.Buffer
	codeTW := tar.NewWriter(&codeBuf)
	hasCode := false

	tr := tar.NewReader(gz)
	for {
		if err := ctx.Err(); err != nil {
			_ = codeTW.Close()
			return ShareManifest{}, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = codeTW.Close()
			return ShareManifest{}, fmt.Errorf("read shared archive entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir {
			_ = codeTW.Close()
			return ShareManifest{}, fmt.Errorf("unsupported archive entry type for %q", hdr.Name)
		}
		if filepath.IsAbs(hdr.Name) || strings.Contains(hdr.Name, "\\") {
			_ = codeTW.Close()
			return ShareManifest{}, fmt.Errorf("unsafe archive path %q", hdr.Name)
		}
		slash := filepath.ToSlash(hdr.Name)
		switch {
		case slash == "tutela-manifest.json":
			raw, err := io.ReadAll(io.LimitReader(tr, 1<<20))
			if err != nil {
				_ = codeTW.Close()
				return ShareManifest{}, err
			}
			if err := json.Unmarshal(raw, &manifest); err != nil {
				_ = codeTW.Close()
				return ShareManifest{}, fmt.Errorf("parse share manifest: %w", err)
			}
			if manifest.Format != ShareFormatV1 {
				_ = codeTW.Close()
				return ShareManifest{}, fmt.Errorf("unsupported share archive format %q", manifest.Format)
			}
			hasManifest = true

		case slash == "postgres.dump" && hdr.Typeflag == tar.TypeReg:
			if parsedScope == ScopeAll || parsedScope == ScopeDB {
				tmpDump, err := os.CreateTemp("", "tutela-import-pg-*.dump")
				if err != nil {
					_ = codeTW.Close()
					return ShareManifest{}, err
				}
				dumpPath = tmpDump.Name()
				_, copyErr := io.Copy(tmpDump, io.LimitReader(tr, 1<<30))
				closeErr := tmpDump.Close()
				if copyErr != nil || closeErr != nil {
					_ = codeTW.Close()
					return ShareManifest{}, errors.Join(copyErr, closeErr)
				}
			}

		case strings.HasPrefix(slash, "code/"):
			rel := strings.TrimPrefix(slash, "code/")
			if rel == "" {
				continue
			}
			base := strings.ToLower(filepath.Base(rel))
			// Never overwrite live .env* secrets on a teammate's machine; only .env*.example templates are permitted.
			if (base == ".env" || strings.HasPrefix(base, ".env.")) && !strings.HasSuffix(base, ".example") {
				_ = codeTW.Close()
				return ShareManifest{}, fmt.Errorf("refusing to import non-sanitized environment file %q", rel)
			}
			if parsedScope == ScopeAll || parsedScope == ScopeCode {
				hasCode = true
				subHdr := *hdr
				subHdr.Name = rel
				if err := codeTW.WriteHeader(&subHdr); err != nil {
					_ = codeTW.Close()
					return ShareManifest{}, err
				}
				if hdr.Typeflag == tar.TypeReg {
					if _, err := io.CopyN(codeTW, tr, hdr.Size); err != nil {
						_ = codeTW.Close()
						return ShareManifest{}, err
					}
				}
			}
		}
	}
	if err := codeTW.Close(); err != nil {
		return ShareManifest{}, err
	}
	if !hasManifest {
		return ShareManifest{}, errors.New("shared archive is missing tutela-manifest.json")
	}
	if dumpPath != "" {
		if cfg.Environment == "prod" {
			return ShareManifest{}, errors.New("refusing to import PostgreSQL dump while environment is marked prod")
		}
		if cfg.PostgresURL == "" {
			return ShareManifest{}, errors.New("shared archive contains a PostgreSQL dump, but postgres_url is not configured in .tutela.yml")
		}
	}
	if hasCode {
		if err := extractTar(bytes.NewReader(codeBuf.Bytes()), root); err != nil {
			return ShareManifest{}, err
		}
	}
	if dumpPath != "" {
		if err := RestorePostgres(ctx, cfg.PostgresURL, dumpPath, true); err != nil {
			return ShareManifest{}, err
		}
	}
	return manifest, nil
}
