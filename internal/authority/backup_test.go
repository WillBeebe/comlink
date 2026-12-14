package authority

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/comlink/internal/admission"
	"github.com/WillBeebe/nexum/v3/circuit"
)

func TestBackupStoppedWriterAndVerify(t *testing.T) {
	ctx := context.Background()
	state := filepath.Join(t.TempDir(), "admission")
	issuer, err := circuit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	audience := "https://api.example.com/mcp"
	a, err := Open(state, Config{Issuer: issuer, Prefix: "bkup0001", Audience: audience, MaxSubscribers: 10}, true)
	if err != nil {
		t.Fatal(err)
	}

	owner, _ := circuit.NewIdentity()
	req, err := admission.Request(owner, "enroll", "", audience, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chal, err := a.Challenge(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := admission.Approve(owner, chal, audience, a.Roots(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Complete(ctx, proof); err != nil {
		t.Fatal(err)
	}
	if err := a.CountAcceptedMessage(); err != nil {
		t.Fatal(err)
	}

	// Must refuse while live writer holds admission.lock.
	liveOut := filepath.Join(t.TempDir(), "live-backup")
	if _, err := Backup(ctx, state, liveOut); err == nil {
		t.Fatal("backup succeeded while live authority held lock")
	}
	if _, err := os.Stat(liveOut); !os.IsNotExist(err) {
		t.Fatal("failed live backup left output directory behind")
	}

	// Stop authority, then run backup + verify.
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "snapshot-1")
	manifest, err := Backup(ctx, state, out)
	if err != nil {
		t.Fatalf("Backup failed: %v", err)
	}
	if manifest.Metadata.Prefix != "bkup0001" || manifest.Metadata.SubscribersTotal != 1 || manifest.Metadata.MessagesAccepted != 1 {
		t.Fatalf("unexpected backup metadata: %+v", manifest.Metadata)
	}

	verified, err := VerifyBackup(ctx, out)
	if err != nil {
		t.Fatalf("VerifyBackup failed: %v", err)
	}
	if verified.Metadata != manifest.Metadata {
		t.Fatalf("verified metadata mismatch: %+v vs %+v", verified.Metadata, manifest.Metadata)
	}

	// Refuse overwriting existing output directory.
	if _, err := Backup(ctx, state, out); err == nil {
		t.Fatal("backup overwrote existing output directory")
	}

	// Tampering with RECOVERY_ONLY marker or adding extra file must fail verification.
	extra := filepath.Join(out, "extra.txt")
	if err := os.WriteFile(extra, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(ctx, out); err == nil {
		t.Fatal("verify accepted extra file")
	}
	_ = os.Remove(extra)

	if err := os.Chmod(filepath.Join(out, "authority.json"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "authority.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBackup(ctx, out); err == nil {
		t.Fatal("verify accepted tampered authority.json")
	}
}
