package main

import (
	"archive/zip"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseOptions(t *testing.T) {
	opts, err := parseOptions([]string{"quality", "--stage", "vet", "--stage", "lint"})
	if err != nil {
		t.Fatalf("parseOptions failed: %v", err)
	}
	if opts.command != "quality" || len(opts.stages) != 2 {
		t.Fatalf("unexpected parsed options: %+v", opts)
	}
	if _, err := parseOptions([]string{"commit-msg"}); err == nil {
		t.Fatal("expected error when commit-msg has no target flag")
	}
	if _, err := parseOptions([]string{"quality", "--stage", "nonexistent"}); err == nil {
		t.Fatal("expected error on invalid quality stage")
	}
}

func TestValidateCommitMessage(t *testing.T) {
	for _, valid := range []string{
		"feat: add CPAMC-aligned panel UI\n",
		"fix(masking): handle split SSE placeholders\n\nDetailed explanation.\n",
		"Merge pull request #1 from user/branch\n",
	} {
		if err := validateMessage([]byte(valid)); err != nil {
			t.Errorf("expected valid commit message %q, got error: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"",
		"updated readme\n",
		"feat: missing blank line\nbody here\n",
	} {
		if err := validateMessage([]byte(invalid)); err == nil {
			t.Errorf("expected error for invalid commit message %q", invalid)
		}
	}
}

func TestSemverPattern(t *testing.T) {
	if !semverPattern.MatchString("0.1.0") || !semverPattern.MatchString("1.2.3-rc.1") {
		t.Fatal("expected valid semver to match")
	}
	if semverPattern.MatchString("v0.1.0") || semverPattern.MatchString("01.0.0") {
		t.Fatal("expected invalid semver not to match")
	}
}

func TestAddZipFileAndChecksum(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(dir, "out.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	digest, err := addZipFile(w, src, "sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", digest) != fmt.Sprintf("%x", sha256.Sum256([]byte("hello"))) {
		t.Fatal("unexpected member digest")
	}

	r, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	var names []string
	for _, m := range r.File {
		names = append(names, m.Name)
	}
	if !slices.Contains(names, "sample.txt") {
		t.Fatalf("expected sample.txt in zip, got %v", names)
	}
}
