package exporter

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"palaegis/internal/config"
)

func TestStatusExporterThrottling(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "palaegis_test_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	targetFile := filepath.Join(tmpDir, "status.json")
	cfg := &config.Config{}
	exp := &StatusExporter{
		cfg:         cfg,
		startTime:   time.Now(),
		exportPaths: []string{targetFile},
	}

	st1 := FullStatus{
		Version:   "1.4.1",
		Status:    "active",
		Timestamp: "2026-09-05 12:00:00",
	}

	data1, err := exp.Export(st1, false)
	if err != nil {
		t.Fatalf("first export failed: %v", err)
	}
	if len(data1) == 0 {
		t.Fatalf("expected non-empty data")
	}

	info1, err := os.Stat(targetFile)
	if err != nil {
		t.Fatalf("target file was not created: %v", err)
	}
	mod1 := info1.ModTime()

	st2 := FullStatus{
		Version:   "1.4.1",
		Status:    "active",
		Timestamp: "2026-09-05 12:00:01",
	}
	_, err = exp.Export(st2, false)
	if err != nil {
		t.Fatalf("second export failed: %v", err)
	}

	info2, err := os.Stat(targetFile)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if !info2.ModTime().Equal(mod1) {
		t.Errorf("expected mod time unchanged due to throttling, got %v vs %v", info2.ModTime(), mod1)
	}

	time.Sleep(10 * time.Millisecond)
	st3 := FullStatus{
		Version:   "1.4.1",
		Status:    "active",
		Timestamp: "2026-09-05 12:00:05",
	}
	_, err = exp.Export(st3, true)
	if err != nil {
		t.Fatalf("forced export failed: %v", err)
	}

	info3, err := os.Stat(targetFile)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if info3.ModTime().Equal(mod1) {
		t.Errorf("expected mod time updated on forced export")
	}
}
