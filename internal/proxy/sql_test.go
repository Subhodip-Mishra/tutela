package proxy

import "testing"

func TestIsDestructiveSQL(t *testing.T) {
	tests := []struct {
		name  string
		query string
		want  bool
	}{
		{name: "delete", query: "DELETE FROM users WHERE id = 1", want: true},
		{name: "truncate after comment", query: "/* guarded */ TRUNCATE TABLE logs", want: true},
		{name: "alter after line break", query: "SELECT 1;\nALTER TABLE users ADD COLUMN x int", want: true},
		{name: "delete in CTE", query: "WITH doomed AS (SELECT 1) DELETE FROM users", want: true},
		{name: "keyword in quoted string", query: "SELECT 'DROP TABLE users'", want: false},
		{name: "keyword in dollar string", query: "SELECT $$DELETE FROM users$$", want: false},
		{name: "tagged dollar string", query: "SELECT $body$DROP TABLE users$body$", want: false},
		{name: "keyword in comment", query: "-- DELETE FROM users\nSELECT 1", want: false},
		{name: "read only", query: "SELECT * FROM users", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := IsDestructiveSQL(test.query); got != test.want {
				t.Fatalf("IsDestructiveSQL(%q) = %t, want %t", test.query, got, test.want)
			}
		})
	}
}

func TestExtendedProtocolCheckpointOccursAtExecute(t *testing.T) {
	state := protocolState{statements: make(map[string]string), portals: make(map[string]string)}
	message := func(kind byte, payload string) []byte {
		length := len(payload) + 4
		return append([]byte{kind, byte(length >> 24), byte(length >> 16), byte(length >> 8), byte(length)}, []byte(payload)...)
	}
	if _, ready := state.observe(message('P', "statement\x00DELETE FROM users\x00")); ready {
		t.Fatal("Parse must not trigger the checkpoint before execution")
	}
	if _, ready := state.observe(message('B', "portal\x00statement\x00")); ready {
		t.Fatal("Bind must not trigger the checkpoint")
	}
	query, ready := state.observe(message('E', "portal\x00\x00\x00\x00"))
	if !ready || !IsDestructiveSQL(query) {
		t.Fatalf("Execute should expose the destructive statement, got ready=%t query=%q", ready, query)
	}
}
