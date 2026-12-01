package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLogsCommand(t *testing.T) {
	log := filepath.Join("..", "..", "internal", "pglog", "testdata", "pg18-duration.log")
	dir := t.TempDir()
	rep := filepath.Join(dir, "r.json")
	if code := realMain([]string{"logs", "--no-color", "--report", rep, log}); code != 0 {
		t.Fatalf("exit %d without --ci", code)
	}
	if _, err := os.Stat(rep); err != nil {
		t.Fatal("no report written:", err)
	}
	if code := realMain([]string{"logs", "--ci", log}); code != 1 {
		t.Fatalf("exit %d with --ci and an N+1 in the log, want 1", code)
	}
	// a baseline taken from the same log makes --ci pass
	base := filepath.Join(dir, "base.json")
	if code := realMain([]string{"logs", "--baseline", base, "--update-baseline", log}); code != 0 {
		t.Fatalf("exit %d writing the baseline", code)
	}
	if code := realMain([]string{"logs", "--ci", "--baseline", base, log}); code != 0 {
		t.Fatalf("exit %d against its own baseline, want 0", code)
	}
	empty := filepath.Join(dir, "empty.log")
	os.WriteFile(empty, []byte("2026-12-01 10:00:00.1 UTC [1] LOG:  database system is ready\n"), 0o600)
	if code := realMain([]string{"logs", "--ci", empty}); code != 2 {
		t.Fatalf("exit %d for a log without statements, want 2", code)
	}
	if code := realMain([]string{"logs", "--format", "xml", log}); code != 2 {
		t.Fatalf("exit %d for a bad --format, want 2", code)
	}
	if code := realMain([]string{"logs", filepath.Join(dir, "missing.log")}); code != 2 {
		t.Fatalf("exit %d for a missing file, want 2", code)
	}
}
