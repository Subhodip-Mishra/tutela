package interceptor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnalyzeCommandBlastRadius(t *testing.T) {
	project := t.TempDir()
	dataDir := filepath.Join(project, "data", "nested")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(project, "data", "a.txt"),
		filepath.Join(project, "data", "b.txt"),
		filepath.Join(dataDir, "c.txt"),
		filepath.Join(project, "main.tf"),
	} {
		content := "x"
		if strings.HasSuffix(p, ".tf") {
			content = "resource \"aws_s3_bucket\" \"assets\" {}\nresource \"aws_db_instance\" \"primary\" {}\n"
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	start := time.Now()
	rmReport := AnalyzeCommandBlastRadius(project, "bash", "rm -rf ./data")
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("AnalyzeCommandBlastRadius took %v (>50ms)", elapsed)
	}
	if rmReport == nil || rmReport.Operation != "rm" || rmReport.EstimatedFiles != 3 || !strings.Contains(rmReport.Summary, "3 file(s)") {
		t.Fatalf("unexpected rm blast report: %+v", rmReport)
	}

	tfReport := AnalyzeCommandBlastRadius(project, "bash", "terraform destroy -auto-approve")
	if tfReport == nil || tfReport.Operation != "terraform destroy" || tfReport.EstimatedFiles != 2 || !strings.Contains(tfReport.Summary, "aws_s3_bucket.assets") {
		t.Fatalf("unexpected terraform blast report: %+v", tfReport)
	}

	resetReport := AnalyzeCommandBlastRadius(project, "bash", "git reset --hard HEAD~1")
	if resetReport == nil || resetReport.Operation != "git reset --hard" {
		t.Fatalf("unexpected git reset blast report: %+v", resetReport)
	}

	cleanReport := AnalyzeCommandBlastRadius(project, "bash", "git clean -fd")
	if cleanReport == nil || cleanReport.Operation != "git clean" {
		t.Fatalf("unexpected git clean blast report: %+v", cleanReport)
	}
}

func TestAnalyzeSQLBlastRadius(t *testing.T) {
	cases := []struct {
		query      string
		wantOp     string
		wantTarget string
	}{
		{"DROP TABLE IF EXISTS public.users, orders", "DROP TABLE", "public.users"},
		{"TRUNCATE TABLE audit_logs CASCADE", "TRUNCATE", "audit_logs"},
		{"DELETE FROM sessions", "DELETE (no WHERE)", "sessions"},
		{"DELETE FROM sessions WHERE id = 42", "DELETE", "sessions"},
		{"ALTER TABLE accounts ADD COLUMN role text", "ALTER TABLE", "accounts"},
	}
	for _, tc := range cases {
		report := AnalyzeSQLBlastRadius(tc.query)
		if report == nil {
			t.Fatalf("AnalyzeSQLBlastRadius(%q) = nil", tc.query)
		}
		if report.Operation != tc.wantOp {
			t.Fatalf("AnalyzeSQLBlastRadius(%q).Operation = %q, want %q", tc.query, report.Operation, tc.wantOp)
		}
		if len(report.Targets) == 0 || report.Targets[0] != tc.wantTarget {
			t.Fatalf("AnalyzeSQLBlastRadius(%q).Targets = %v, want first %q", tc.query, report.Targets, tc.wantTarget)
		}
	}
}
