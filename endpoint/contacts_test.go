package endpoint

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestContactsPersistAndRevoke(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contacts.json")
	b := addressBook{path: path}
	number := strings.Repeat("a", 128)
	if err := b.save(Contact{"Ada lab", number, true}); err != nil {
		t.Fatal(err)
	}
	reopened := addressBook{path: path}
	all, err := reopened.access(nil)
	if err != nil || len(all) != 1 || !all[0].CommunicationApproved {
		t.Fatal(all, err)
	}
	if err = b.save(Contact{"Ada lab", strings.Repeat("b", 128), true}); err == nil {
		t.Fatal("silently rebound trusted name")
	}
	if err = b.save(Contact{"Ada lab", number, false}); err != nil {
		t.Fatal(err)
	}
	all, err = reopened.access(nil)
	if err != nil || all[0].CommunicationApproved {
		t.Fatal("revocation not persisted", err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0600 {
		t.Fatal("nonprivate contacts")
	}
}
func TestContactsConcurrentAndCorrupt(t *testing.T) {
	b := addressBook{path: filepath.Join(t.TempDir(), "contacts.json")}
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "c", "d"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			if err := b.save(Contact{name, strings.Repeat(name, 128), false}); err != nil {
				t.Error(err)
			}
		}(name)
	}
	wg.Wait()
	all, err := b.access(nil)
	if err != nil || len(all) != 4 {
		t.Fatal(all, err)
	}
	if err = os.WriteFile(b.path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = b.save(Contact{"e", strings.Repeat("e", 128), true}); err == nil {
		t.Fatal("overwrote corrupt data")
	}
}
