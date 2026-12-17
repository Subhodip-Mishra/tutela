package snapshot

import (
	"bytes"
	"strings"
	"testing"
)

func TestAtomicPostgresRestoreResetsSchemasInsideOneTransaction(t *testing.T) {
	script := makeAtomicPostgresRestore([]byte("-- archive\nBEGIN;\nCREATE TABLE public.users (id integer);\nCOMMIT;\n"), true)
	text := string(script)
	if strings.Count(text, "BEGIN;") != 1 || strings.Count(text, "COMMIT;") != 1 {
		t.Fatalf("restore script has nested transactions:\n%s", text)
	}
	if !bytes.Contains(script, []byte("DROP SCHEMA IF EXISTS public CASCADE")) || !bytes.Contains(script, []byte("DROP SCHEMA %I CASCADE")) {
		t.Fatalf("restore script does not remove post-snapshot schemas:\n%s", text)
	}
	if strings.Index(text, "DROP SCHEMA IF EXISTS public CASCADE") > strings.Index(text, "CREATE TABLE public.users") {
		t.Fatalf("restore objects run before schema cleanup:\n%s", text)
	}
}

func TestAtomicPostgresRestoreCanRetainExistingSchemas(t *testing.T) {
	text := string(makeAtomicPostgresRestore([]byte("CREATE TABLE public.users (id integer);\n"), false))
	if strings.Contains(text, "DROP SCHEMA") {
		t.Fatalf("non-clean restore unexpectedly drops schemas:\n%s", text)
	}
	if strings.Count(text, "BEGIN;") != 1 || strings.Count(text, "COMMIT;") != 1 {
		t.Fatalf("restore script is not atomic:\n%s", text)
	}
}
