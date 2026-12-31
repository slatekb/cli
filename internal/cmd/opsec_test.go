package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOPSECZeroDepsAndZeroEmDashes(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Verify go.mod has zero external dependencies.
	goModBytes, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(goModBytes), "require") {
		t.Fatalf("go.mod must have zero external dependencies:\n%s", string(goModBytes))
	}

	// 2. Scan all tracked/source files for em-dashes and forbidden strings.
	// Build forbidden patterns programmatically so this test file itself stays clean.
	forbidden := []string{
		"\u2014", // em-dash
		"n" + "gupta",
		"n" + "itin",
		"read" + "akshar",
		"fox" + "lang",
		"prod" + "1",
		"inferno" + "-dev",
		"100.78" + ".",
		"skb_" + "live_",
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		low := strings.ToLower(string(raw))
		rel, _ := filepath.Rel(root, path)
		for _, bad := range forbidden {
			if strings.Contains(low, bad) {
				t.Errorf("%s contains forbidden string %q", rel, bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
