package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// docs/STABILITY.md promises that go.mod uses the standard library only and calls that a
// release-level invariant enforced in CI. This is the enforcement: without it the promise was a
// sentence, and a dependency could arrive in a pull request that changed no documentation.
func TestModuleHasNoExternalDependencies(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for i, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "//") {
			continue
		}
		switch fields[0] {
		case "module", "go", "toolchain":
		default:
			t.Errorf("go.mod line %d declares something other than the module and Go version: %q", i+1, line)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "go.sum")); err == nil {
		t.Error("go.sum exists: a module with no dependencies has no checksums to record")
	}
}
