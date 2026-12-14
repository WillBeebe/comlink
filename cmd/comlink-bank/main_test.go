package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAgentIDs(t *testing.T) {
	t.Parallel()

	ids, err := loadAgentIDs(`["ag-0","ag-1","ag-2"]`, "")
	if err != nil || len(ids) != 3 || ids[2] != "ag-2" {
		t.Fatalf("inline JSON failed: ids=%v err=%v", ids, err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "agents.json")
	if err := os.WriteFile(path, []byte(`["ag-s00-00000","ag-s00-00001"]`), 0600); err != nil {
		t.Fatal(err)
	}
	ids, err = loadAgentIDs("", path)
	if err != nil || len(ids) != 2 || ids[1] != "ag-s00-00001" {
		t.Fatalf("file JSON failed: ids=%v err=%v", ids, err)
	}

	if _, err := loadAgentIDs(`["a"]`, path); err == nil {
		t.Fatal("expected error when both --agents-json and --agents-file are set")
	}
	if _, err := loadAgentIDs("", ""); err == nil {
		t.Fatal("expected error when neither flag is set")
	}
	if _, err := loadAgentIDs(`[]`, ""); err == nil {
		t.Fatal("expected error on empty agent list")
	}
	if _, err := loadAgentIDs(`["a","a"]`, ""); err == nil {
		t.Fatal("expected error on duplicate agent IDs")
	}
	if _, err := loadAgentIDs(`["a",""]`, ""); err == nil {
		t.Fatal("expected error on empty agent ID")
	}
}
