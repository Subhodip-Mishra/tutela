package interceptor

import "testing"

func TestDestructiveShellCommand(t *testing.T) {
	tests := []struct {
		name    string
		shell   string
		command string
		want    bool
	}{
		{name: "second command in sequence", command: "echo preparing; rm -rf ./data", want: true},
		{name: "quoted text is not a command", command: "echo 'rm -rf ./data'", want: false},
		{name: "nested shell", command: "bash -c 'git reset --hard'", want: true},
		{name: "SQL passed to client", command: "psql -c 'DELETE FROM users'", want: true},
		{name: "PowerShell remove", shell: "powershell", command: "Remove-Item -Recurse data", want: true},
		{name: "read only shell", command: "go test ./...", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, _, err := DestructiveShellCommand(test.shell, test.command)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("DestructiveShellCommand(%q) = %t, want %t", test.command, got, test.want)
			}
		})
	}
}
