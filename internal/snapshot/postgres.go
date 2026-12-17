package snapshot

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func DumpPostgres(ctx context.Context, dsn, destination string) error {
	env, err := postgresEnvironment(dsn)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return fmt.Errorf("create PostgreSQL snapshot directory: %w", err)
	}
	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create PostgreSQL snapshot: %w", err)
	}
	binary, err := exec.LookPath("pg_dump")
	if err != nil {
		out.Close()
		os.Remove(destination)
		return fmt.Errorf("pg_dump is required to snapshot PostgreSQL: %w", err)
	}
	command := exec.CommandContext(ctx, binary, "--format=custom", "--no-owner", "--no-acl")
	command.Env = env
	command.Stdout = out
	command.Stderr = os.Stderr
	runErr := command.Run()
	closeErr := out.Close()
	if runErr != nil {
		os.Remove(destination)
		return fmt.Errorf("run pg_dump: %w", runErr)
	}
	if closeErr != nil {
		os.Remove(destination)
		return fmt.Errorf("close PostgreSQL snapshot: %w", closeErr)
	}
	return nil
}

func RestorePostgres(ctx context.Context, dsn, source string, clean bool) error {
	env, err := postgresEnvironment(dsn)
	if err != nil {
		return err
	}
	parsed, err := url.Parse(dsn)
	if err != nil {
		return fmt.Errorf("parse PostgreSQL URL: %w", err)
	}
	database := strings.TrimPrefix(parsed.Path, "/")
	if database == "" {
		return errors.New("PostgreSQL URL must include a database name")
	}
	binary, err := exec.LookPath("pg_restore")
	if err != nil {
		return fmt.Errorf("pg_restore is required to restore PostgreSQL: %w", err)
	}
	args := []string{"--exit-on-error", "--no-owner", "--no-acl", "--single-transaction"}
	if clean {
		args = append(args, "--clean", "--if-exists")
	}
	sqlFile, err := os.CreateTemp("", "tutela-pg-restore-*.sql")
	if err != nil {
		return fmt.Errorf("create PostgreSQL restore script: %w", err)
	}
	sqlPath := sqlFile.Name()
	if err := sqlFile.Close(); err != nil {
		_ = os.Remove(sqlPath)
		return fmt.Errorf("close PostgreSQL restore script: %w", err)
	}
	defer os.Remove(sqlPath)
	args = append(args, "--file="+sqlPath, source)
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = env
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("run pg_restore: %w", err)
	}
	script, err := os.ReadFile(sqlPath)
	if err != nil {
		return fmt.Errorf("read generated PostgreSQL restore script: %w", err)
	}
	script = makeAtomicPostgresRestore(script, clean)
	if err := os.WriteFile(sqlPath, script, 0600); err != nil {
		return fmt.Errorf("prepare atomic PostgreSQL restore script: %w", err)
	}
	psql, err := exec.LookPath("psql")
	if err != nil {
		return fmt.Errorf("psql is required to apply the atomic PostgreSQL restore: %w", err)
	}
	apply := exec.CommandContext(ctx, psql, "--set=ON_ERROR_STOP=1", "--file="+sqlPath)
	apply.Env = env
	apply.Stderr = os.Stderr
	if err := apply.Run(); err != nil {
		return fmt.Errorf("run atomic PostgreSQL restore: %w", err)
	}
	return nil
}

func makeAtomicPostgresRestore(script []byte, clean bool) []byte {
	lines := strings.Split(string(script), "\n")
	beginLine, commitLine := -1, -1
	for i, line := range lines {
		if beginLine < 0 && strings.EqualFold(strings.TrimSpace(line), "BEGIN;") { beginLine = i }
		if strings.EqualFold(strings.TrimSpace(line), "COMMIT;") { commitLine = i }
	}
	var body strings.Builder
	for i, line := range lines {
		if i == beginLine || i == commitLine { continue }
		body.WriteString(line)
		if i < len(lines)-1 { body.WriteByte('\n') }
	}
	var out strings.Builder
	out.WriteString("BEGIN;\n")
	if clean {
		out.WriteString("DO $$ DECLARE s RECORD; BEGIN FOR s IN SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT IN ('pg_catalog', 'information_schema', 'public') AND schema_name NOT LIKE 'pg_toast%' AND schema_name NOT LIKE 'pg_temp%' LOOP EXECUTE format('DROP SCHEMA %I CASCADE', s.schema_name); END LOOP; END $$;\n")
		out.WriteString("DROP SCHEMA IF EXISTS public CASCADE;\nCREATE SCHEMA public;\nGRANT ALL ON SCHEMA public TO CURRENT_USER;\nGRANT USAGE ON SCHEMA public TO PUBLIC;\n")
	}
	cleaned := []byte(body.String())
	out.Write(cleaned)
	if len(cleaned) > 0 && cleaned[len(cleaned)-1] != '\n' {
		out.WriteByte('\n')
	}
	out.WriteString("COMMIT;\n")
	return []byte(out.String())
}

func postgresEnvironment(dsn string) ([]string, error) {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse PostgreSQL URL: %w", err)
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return nil, fmt.Errorf("PostgreSQL URL must use postgres or postgresql scheme")
	}
	host := parsed.Hostname()
	if host == "" {
		return nil, errors.New("PostgreSQL URL must include a host")
	}
	port := parsed.Port()
	if port == "" {
		port = "5432"
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return nil, fmt.Errorf("invalid PostgreSQL port %q", port)
	}
	database := parsed.Path
	if len(database) > 1 {
		database = database[1:]
	}
	if database == "" {
		return nil, errors.New("PostgreSQL URL must include a database name")
	}
	values := map[string]string{
		"PGHOST": host, "PGPORT": port, "PGDATABASE": database,
	}
	if parsed.User != nil {
		values["PGUSER"] = parsed.User.Username()
		if password, ok := parsed.User.Password(); ok {
			values["PGPASSWORD"] = password
		}
	}
	for _, key := range []string{"sslmode", "application_name", "connect_timeout", "options"} {
		if value := parsed.Query().Get(key); value != "" {
			values["PG"+toEnvKey(key)] = value
		}
	}
	env := os.Environ()
	for key, value := range values {
		prefix := key + "="
		filtered := env[:0]
		for _, variable := range env {
			if !strings.HasPrefix(variable, prefix) {
				filtered = append(filtered, variable)
			}
		}
		env = append(filtered, prefix+value)
	}
	return env, nil
}

func toEnvKey(value string) string {
	result := make([]byte, 0, len(value))
	upperNext := true
	for i := 0; i < len(value); i++ {
		char := value[i]
		if char == '_' {
			result = append(result, '_')
			upperNext = true
			continue
		}
		if upperNext && char >= 'a' && char <= 'z' {
			char -= 'a' - 'A'
		}
		result = append(result, char)
		upperNext = false
	}
	return string(result)
}
