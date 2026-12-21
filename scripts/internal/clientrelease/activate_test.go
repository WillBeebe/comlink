package clientrelease

import (
	"os"
	"path/filepath"
	"testing"
)

func TestActivateProtectsExistingInstallation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("installer refuses root")
	}
	for _, cause := range []string{"no-upgrade", "target-link", "target-writable", "notice-link", "backup-conflict", "unsafe-parent", "upgrade"} {
		t.Run(cause, func(t *testing.T) {
			installed, staged := t.TempDir(), t.TempDir()
			target, binary := filepath.Join(installed, "comlink"), filepath.Join(staged, "comlink")
			write := func(path, contents string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(contents), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			check := func(path, want string) {
				t.Helper()
				got, err := os.ReadFile(path)
				if err != nil || string(got) != want {
					t.Fatalf("%s = %q, %v, want %q", path, got, err, want)
				}
			}
			write(binary, "new")
			write(filepath.Join(staged, NoticesName), "new notices")
			linkOrWrite := func(path, contents string, link bool) {
				t.Helper()
				if !link {
					write(path, contents)
					return
				}
				write(path+".original", contents)
				if err := os.Symlink(path+".original", path); err != nil {
					t.Fatal(err)
				}
			}
			notice := filepath.Join(installed, NoticesName)
			linkOrWrite(target, "old", cause == "target-link")
			linkOrWrite(notice, "old notices", cause == "notice-link")
			digest, err := SHA256File(target)
			if err != nil {
				t.Fatal(err)
			}
			backup := target + ".previous-" + digest[:16]
			switch cause {
			case "target-writable":
				if err := os.Chmod(target, 0o777); err != nil {
					t.Fatal(err)
				}
			case "unsafe-parent":
				if err := os.Chmod(installed, 0o777); err != nil {
					t.Fatal(err)
				}
			case "backup-conflict":
				write(backup, "conflicting backup")
			}
			outcome, err := Activate(target, binary, true, cause != "no-upgrade")
			if cause == "upgrade" {
				if err != nil || outcome != "upgraded" {
					t.Fatalf("upgrade: %q, %v", outcome, err)
				}
				check(backup, "old")
				check(backup+"-THIRD_PARTY_NOTICES.txt", "old notices")
				check(target, "new")
				check(notice, "new notices")
				return
			}
			if err == nil {
				t.Fatalf("unexpected activation %q", outcome)
			}
			check(target, "old")
			check(notice, "old notices")
		})
	}
}
