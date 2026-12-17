package interceptor

import (
	"bytes"
	"strings"
	"testing"
)

func TestDestructiveCommand(t *testing.T) {
	tests := []struct {
		args []string
		want bool
	}{
		{args: []string{"rm", "-rf", "tmp"}, want: true},
		{args: []string{"git", "reset", "--hard"}, want: true},
		{args: []string{"docker", "volume", "rm", "db-data"}, want: true},
		{args: []string{"terraform", "destroy", "-auto-approve"}, want: true},
		{args: []string{"git.exe", "reset", "--hard"}, want: true},
		{args: []string{"Remove-Item", "-Recurse", "data"}, want: true},
		{args: []string{"docker", "compose", "down", "-v"}, want: true},
		{args: []string{"go", "test", "./..."}, want: false},
		{args: []string{"psql", "-c", "DELETE\nFROM users"}, want: true},
		{args: []string{"npm", "run", "clean"}, want: true},
		{args: []string{"yarn", "clean"}, want: true},
		{args: []string{"pnpm", "clean"}, want: true},
		{args: []string{"make", "clean"}, want: true},
		{args: []string{"prisma", "migrate", "reset"}, want: true},
		{args: []string{"git", "clean", "-fd"}, want: true},
	}
	for _, test := range tests {
		t.Run(test.args[0], func(t *testing.T) {
			got, _ := DestructiveCommand(test.args)
			if got != test.want {
				t.Fatalf("DestructiveCommand(%q) = %t, want %t", test.args, got, test.want)
			}
		})
	}
}

func TestScriptRunnerCheckpointClassification(t *testing.T) {
	for _, test := range []struct {
		args []string
		want bool
	}{
		{[]string{"node", "cleanup.js"}, true}, {[]string{"python3", "scripts/reset.py"}, true},
		{[]string{"bash", "./clean.sh"}, true}, {[]string{"pwsh", "-File", "cleanup.ps1"}, true},
		{[]string{"node", "-e", "process.exit(0)"}, false}, {[]string{"go", "run", "cleanup.go"}, false},
	} {
		if got := ScriptRunnerCommand(test.args); got != test.want {
			t.Errorf("ScriptRunnerCommand(%q) = %t, want %t", test.args, got, test.want)
		}
	}
}

func TestSecretLeakDetectionAndStreamingRedaction(t *testing.T) {
	for _, command := range []string{"cat .env", "Get-Content .env.local", "type .env", "printenv"} {
		if !ReadsSecretData("bash", command) {
			t.Errorf("ReadsSecretData missed %q", command)
		}
	}
	var out bytes.Buffer
	w := NewSecretRedactingWriter(&out, []string{"my-secret-token"})
	for _, chunk := range []string{"before my-se", "cret-to", "ken after"} {
		if _, err := w.Write([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "my-secret-token") || !strings.Contains(out.String(), RedactedSecret) {
		t.Fatalf("stream redaction failed: %q", out.String())
	}
}

func TestRedact(t *testing.T) {
	got := Redact("PASSWORD=hunter2 token:secret postgres://alice:hunter2@db/app --password hunter2 Authorization: Bearer abc.def")
	for _, secret := range []string{"hunter2", "secret", "abc.def"} {
		if strings.Contains(got, secret) {
			t.Fatalf("Redact leaked %q: %s", secret, got)
		}
	}
}

func TestTargetsTutelaState(t *testing.T) {
	tests := []struct {
		command string
		want    bool
	}{
		{command: "rm -rf ~/.tutela", want: true},
		{command: "rm -rf $HOME/.tutela/checkpoints", want: true},
		{command: `Remove-Item -Recurse "%USERPROFILE%\.tutela\environment.key"`, want: true},
		{command: `rm -rf C:\Users\alice\.tutela\vault`, want: true},
		{command: "rm -rf .tutela", want: true},
		{command: "cat .tutela.yml", want: false},
		{command: "rm -rf ./generated", want: false},
	}
	for _, test := range tests {
		if got := TargetsTutelaState(test.command); got != test.want {
			t.Errorf("TargetsTutelaState(%q) = %t, want %t", test.command, got, test.want)
		}
	}
}
