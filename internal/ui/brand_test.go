package ui

import (
	"os"
	"strings"
	"testing"
)

func TestMascotContainsExactArt(t *testing.T) {
	for _, line := range []string{
		"    ▄██████▄",
		"  ▄███▀██▀███▄",
		"  ████████████",
		"  ██▀██▀▀██▀██",
	} {
		if !strings.Contains(mascotArt, line) {
			t.Fatalf("mascot is missing expected line %q", line)
		}
	}
}

func TestInteractiveScreensReturnCleanlyWithoutTTY(t *testing.T) {
	if IsInteractiveTerminal(os.Stdin, os.Stdout) {
		t.Skip("test process has a terminal")
	}
	if _, selected, err := TimelineWithSnow(nil, true, t.TempDir()); err != nil || selected {
		t.Fatalf("non-TTY timeline = selected %t, err %v", selected, err)
	}
	if _, err := Confirm("claude", "rm -rf build", t.TempDir(), true); err == nil {
		t.Fatal("non-TTY confirmation should fail closed")
	}
	if _, err := ReviewChanges(t.TempDir(), []string{"1 file changed"}, true); err == nil {
		t.Fatal("non-TTY review should return without prompting")
	}
}

func TestHeaderHasVersionVaultAndWorkingDirectory(t *testing.T) {
	header := Header(`C:\workspace\demo`)
	for _, text := range []string{"Tutela " + Version, "Local Vault · AES-256 & Shadow-Git", `C:\workspace\demo`} {
		if !strings.Contains(header, text) {
			t.Fatalf("header is missing %q: %s", text, header)
		}
	}
}

func TestSnowMovesInStaggeredSteps(t *testing.T) {
	flakes := []snowflake{{x: 1, y: 0, glyph: "·"}, {x: 2, y: 0, glyph: "*"}}
	advanceSnow(flakes, 10, 5)
	if flakes[0].y != 1 || flakes[1].y != 0 {
		t.Fatalf("first frame was not staggered: %+v", flakes)
	}
	advanceSnow(flakes, 10, 5)
	if flakes[0].y != 1 || flakes[1].y != 1 {
		t.Fatalf("second frame did not advance remaining flakes: %+v", flakes)
	}
}
