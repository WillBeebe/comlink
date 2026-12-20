package adapter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMemoryFSNoHostWritesAndClose(t *testing.T) {
	fs := NewBoundedMemoryFS()
	dir := t.TempDir()
	p := filepath.Join(dir, "speech.txt")
	if err := fs.WriteFile(p, "synthetic private speech"); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("BoundedMemoryFS must never write to host filesystem")
	}
	got, err := fs.ReadFile(p)
	if err != nil || got != "synthetic private speech" {
		t.Fatalf("ReadFile = (%q, %v)", got, err)
	}
	fs.Clear()
	if fs.FileCount() != 0 {
		t.Fatalf("FileCount after Clear = %d", fs.FileCount())
	}
	if _, err := fs.ReadFile(p); err == nil {
		t.Fatal("ReadFile after Clear must fail")
	}
}

func TestMemoryFSLimitsAreAtomic(t *testing.T) {
	fs := NewBoundedMemoryFS()
	fs.MaxBytes = 4
	if err := fs.WriteFile("/a", "1234"); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := fs.AppendFile("/a", "5"); err == nil {
		t.Fatal("AppendFile over MaxBytes must fail")
	}
	if got, _ := fs.ReadFile("/a"); got != "1234" {
		t.Fatalf("atomic rollback failed: got %q", got)
	}
	if err := fs.WriteFile("/new/dir/a", "12345"); err == nil {
		t.Fatal("WriteFile over MaxBytes must fail")
	}
	if exists, _ := fs.Exists("/new"); exists {
		t.Fatal("failed WriteFile must not create parent directories")
	}
	fs.MaxEntries = fs.EntryCount()
	if err := fs.Mkdir("/overflow", false); err == nil {
		t.Fatal("Mkdir over MaxEntries must fail")
	}
	if exists, _ := fs.Exists("/overflow"); exists {
		t.Fatal("failed Mkdir must not leave entry")
	}
}

func TestMemoryFSEntriesUnicodeRenameAndRemove(t *testing.T) {
	fs := NewBoundedMemoryFS()
	if err := fs.Mkdir("/a/b", true); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := fs.WriteFile("/a/b/one", "🛰"); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	st, err := fs.Stat("/a/b/one")
	if err != nil || st.Size != 4 {
		t.Fatalf("Stat = (%+v, %v), want size=4", st, err)
	}
	entries, err := fs.ReaddirWithTypes("/a/b")
	if err != nil || len(entries) != 1 || entries[0].Name != "one" || entries[0].Type != "file" {
		t.Fatalf("ReaddirWithTypes = (%+v, %v)", entries, err)
	}
	if err := fs.Rename("/a/b/one", "/a/b/one"); err != nil {
		t.Fatalf("self-rename: %v", err)
	}
	if err := fs.Rename("/a/b/one", "/a/two"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if got, err := fs.ReadFile("/a/two"); err != nil || got != "🛰" {
		t.Fatalf("ReadFile after rename = (%q, %v)", got, err)
	}
	if err := fs.Rm("/a", false, false); err == nil {
		t.Fatal("non-recursive Rm of non-empty dir must fail")
	}
	if err := fs.Rm("/a", true, false); err != nil {
		t.Fatalf("recursive Rm: %v", err)
	}
	if exists, _ := fs.Exists("/a/two"); exists {
		t.Fatal("/a/two should be removed")
	}
}

func TestMemoryFSInvalidPathsAndFileParent(t *testing.T) {
	fs := NewBoundedMemoryFS()
	for _, p := range []string{"relative", "/bad\x00name", "/" + strings.Repeat("a", 4096)} {
		if err := fs.WriteFile(p, ""); err == nil {
			t.Fatalf("invalid path %q must fail", p)
		}
	}
	if err := fs.WriteFile("/file", "data"); err != nil {
		t.Fatalf("WriteFile /file: %v", err)
	}
	if err := fs.WriteFile("/file/child", "data"); err == nil {
		t.Fatal("writing under a file parent must fail")
	}
	if err := fs.Rm("/", true, false); err == nil {
		t.Fatal("removing root must be refused")
	}
}
