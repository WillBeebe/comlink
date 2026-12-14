package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	BackupSchemaVersion = "comlink-admission-telemetry-v1"
	BackupMarkerContent = "RECOVERY_ONLY\nNOT_AUTHORIZED_FOR_LIVE_ADMISSION\n"
	maxBackupDBBytes    = 64 << 20 // 64 MiB safety ceiling for metadata-only admission snapshots
)

var expectedBackupTables = map[string]bool{
	"comlink_authority":          true,
	"comlink_subscribers":        true,
	"comlink_reserved_numbers":   true,
	"comlink_reserved_authority": true,
	"comlink_public_stats":       true,
	"nex_identity_bindings":      true,
}

// BackupMetadata summarizes non-secret authority state captured inside a RECOVERY_ONLY backup.
type BackupMetadata struct {
	SchemaVersion      string `json:"schema_version"`
	Authority          string `json:"authority"`
	Prefix             string `json:"prefix"`
	Audience           string `json:"audience"`
	SubscribersTotal   int64  `json:"subscribers_total"`
	SubscribersRevoked int64  `json:"subscribers_revoked"`
	BindingsTotal      int64  `json:"bindings_total"`
	MessagesAccepted   int64  `json:"messages_accepted"`
}

// BackupManifest seals a four-file RECOVERY_ONLY admission backup directory.
type BackupManifest struct {
	Version       int               `json:"version"`
	Kind          string            `json:"kind"`
	SchemaVersion string            `json:"schema_version"`
	CreatedAt     string            `json:"created_at"`
	Files         map[string]string `json:"files"`
	Metadata      BackupMetadata    `json:"metadata"`
}

// Backup creates a stopped-writer, RECOVERY_ONLY metadata snapshot of stateDir
// inside a new non-existent outDir. It acquires an exclusive non-blocking flock
// on the existing admission.lock without creating or removing the lock file, so
// running it against a live authority is refused immediately.
func Backup(ctx context.Context, stateDir, outDir string) (BackupManifest, error) {
	if stateDir == "" || outDir == "" {
		return BackupManifest{}, errors.New("state and out directories are required")
	}
	if _, err := os.Lstat(outDir); err == nil {
		return BackupManifest{}, errors.New("backup output directory must not already exist")
	} else if !errors.Is(err, os.ErrNotExist) {
		return BackupManifest{}, err
	}

	lockPath := filepath.Join(stateDir, "admission.lock")
	lockInfo, err := os.Lstat(lockPath)
	if err != nil || !lockInfo.Mode().IsRegular() {
		return BackupManifest{}, errors.New("existing admission.lock required")
	}
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return BackupManifest{}, errors.New("cannot open admission.lock")
	}
	defer lockFile.Close()
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return BackupManifest{}, errors.New("authority writer is active; stop the service before backing up")
	}
	defer unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)

	srcDB := filepath.Join(stateDir, "admission.db")
	st, err := os.Lstat(srcDB)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maxBackupDBBytes {
		return BackupManifest{}, errors.New("admission.db unavailable or exceeds size cap")
	}

	parent := filepath.Dir(filepath.Clean(outDir))
	if err := os.MkdirAll(parent, 0700); err != nil {
		return BackupManifest{}, err
	}
	stageDir, err := os.MkdirTemp(parent, ".comlink-backup-stage-*")
	if err != nil {
		return BackupManifest{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(stageDir)
		}
	}()
	if err := os.Chmod(stageDir, 0700); err != nil {
		return BackupManifest{}, err
	}

	// Write RECOVERY_ONLY marker first so even an interrupted directory is clearly marked.
	markerPath := filepath.Join(stageDir, "RECOVERY_ONLY")
	if err := writeFileSynced(markerPath, []byte(BackupMarkerContent), 0400); err != nil {
		return BackupManifest{}, err
	}

	dstDB := filepath.Join(stageDir, "admission.db")
	if err := snapshotAdmissionDB(ctx, srcDB, dstDB); err != nil {
		return BackupManifest{}, err
	}
	dstInfo, err := os.Lstat(dstDB)
	if err != nil || !dstInfo.Mode().IsRegular() || dstInfo.Size() <= 0 || dstInfo.Size() > maxBackupDBBytes {
		return BackupManifest{}, errors.New("snapshot admission.db exceeds size cap")
	}
	if err := os.Chmod(dstDB, 0400); err != nil {
		return BackupManifest{}, err
	}

	meta, err := inspectAdmissionDB(ctx, dstDB)
	if err != nil {
		return BackupManifest{}, err
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return BackupManifest{}, err
	}
	metaBytes = append(metaBytes, '\n')
	metaPath := filepath.Join(stageDir, "authority.json")
	if err := writeFileSynced(metaPath, metaBytes, 0400); err != nil {
		return BackupManifest{}, err
	}

	files := map[string]string{}
	for _, name := range []string{"RECOVERY_ONLY", "admission.db", "authority.json"} {
		sum, err := sha256File(filepath.Join(stageDir, name))
		if err != nil {
			return BackupManifest{}, err
		}
		files[name] = sum
	}
	manifest := BackupManifest{
		Version:       1,
		Kind:          "comlink-recovery-only-backup",
		SchemaVersion: BackupSchemaVersion,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		Files:         files,
		Metadata:      meta,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return BackupManifest{}, err
	}
	manifestBytes = append(manifestBytes, '\n')
	if err := writeFileSynced(filepath.Join(stageDir, "manifest.json"), manifestBytes, 0400); err != nil {
		return BackupManifest{}, err
	}
	if err := syncDir(stageDir); err != nil {
		return BackupManifest{}, err
	}
	if err := os.Rename(stageDir, outDir); err != nil {
		return BackupManifest{}, err
	}
	_ = syncDir(parent)
	committed = true
	return manifest, nil
}

// VerifyBackup validates a RECOVERY_ONLY admission backup directory offline.
// Verification confirms structural integrity and digest agreement only; it never
// authorizes reopening an old snapshot over a newer authority state.
func VerifyBackup(ctx context.Context, backupDir string) (BackupManifest, error) {
	info, err := os.Lstat(backupDir)
	if err != nil || !info.IsDir() {
		return BackupManifest{}, errors.New("backup directory unavailable")
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return BackupManifest{}, err
	}
	expectedNames := []string{"RECOVERY_ONLY", "admission.db", "authority.json", "manifest.json"}
	gotNames := make([]string, 0, len(entries))
	for _, e := range entries {
		fi, err := os.Lstat(filepath.Join(backupDir, e.Name()))
		if err != nil || !fi.Mode().IsRegular() {
			return BackupManifest{}, fmt.Errorf("backup contains non-regular entry %q", e.Name())
		}
		gotNames = append(gotNames, e.Name())
	}
	sort.Strings(gotNames)
	if strings.Join(gotNames, ",") != strings.Join(expectedNames, ",") {
		return BackupManifest{}, errors.New("backup directory file set mismatch")
	}

	marker, err := os.ReadFile(filepath.Join(backupDir, "RECOVERY_ONLY"))
	if err != nil || !bytes.Equal(marker, []byte(BackupMarkerContent)) {
		return BackupManifest{}, errors.New("invalid RECOVERY_ONLY marker")
	}

	rawManifest, err := os.ReadFile(filepath.Join(backupDir, "manifest.json"))
	if err != nil || len(rawManifest) > 65536 {
		return BackupManifest{}, errors.New("manifest.json unavailable or too large")
	}
	var manifest BackupManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return BackupManifest{}, errors.New("invalid manifest.json")
	}
	if manifest.Version != 1 || manifest.Kind != "comlink-recovery-only-backup" || manifest.SchemaVersion != BackupSchemaVersion {
		return BackupManifest{}, errors.New("unsupported backup manifest header")
	}
	if len(manifest.Files) != 3 {
		return BackupManifest{}, errors.New("manifest file list mismatch")
	}
	for _, name := range []string{"RECOVERY_ONLY", "admission.db", "authority.json"} {
		want, ok := manifest.Files[name]
		if !ok {
			return BackupManifest{}, fmt.Errorf("manifest missing %s", name)
		}
		got, err := sha256File(filepath.Join(backupDir, name))
		if err != nil || got != want {
			return BackupManifest{}, fmt.Errorf("digest mismatch for %s", name)
		}
	}

	rawMeta, err := os.ReadFile(filepath.Join(backupDir, "authority.json"))
	if err != nil || len(rawMeta) > 65536 {
		return BackupManifest{}, errors.New("authority.json unavailable")
	}
	var fileMeta BackupMetadata
	if err := json.Unmarshal(rawMeta, &fileMeta); err != nil {
		return BackupManifest{}, errors.New("invalid authority.json")
	}
	dbMeta, err := inspectAdmissionDB(ctx, filepath.Join(backupDir, "admission.db"))
	if err != nil {
		return BackupManifest{}, err
	}
	if fileMeta != dbMeta || manifest.Metadata != dbMeta {
		return BackupManifest{}, errors.New("metadata mismatch between manifest, authority.json, and admission.db")
	}
	return manifest, nil
}

func snapshotAdmissionDB(ctx context.Context, srcDB, dstDB string) error {
	dsn := url.URL{Scheme: "file", Path: srcDB, RawQuery: "mode=ro&_pragma=busy_timeout(1000)"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	escaped := strings.ReplaceAll(dstDB, "'", "''")
	if _, err := db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return err
	}
	return nil
}

func inspectAdmissionDB(ctx context.Context, dbPath string) (BackupMetadata, error) {
	st, err := os.Lstat(dbPath)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maxBackupDBBytes {
		return BackupMetadata{}, errors.New("admission.db invalid or exceeds size limit")
	}
	dsn := url.URL{Scheme: "file", Path: dbPath, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return BackupMetadata{}, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var integrity string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		return BackupMetadata{}, errors.New("sqlite integrity check failed")
	}

	rows, err := db.QueryContext(ctx, `SELECT type, name FROM sqlite_master`)
	if err != nil {
		return BackupMetadata{}, err
	}
	defer rows.Close()
	seenTables := map[string]bool{}
	for rows.Next() {
		var kind, name string
		if err := rows.Scan(&kind, &name); err != nil {
			return BackupMetadata{}, err
		}
		switch kind {
		case "table":
			if !expectedBackupTables[name] {
				return BackupMetadata{}, fmt.Errorf("unexpected table %q in admission.db", name)
			}
			seenTables[name] = true
		case "index":
			if !strings.HasPrefix(name, "sqlite_autoindex_") {
				return BackupMetadata{}, fmt.Errorf("unexpected index %q in admission.db", name)
			}
		default:
			return BackupMetadata{}, fmt.Errorf("unexpected sqlite object %s %q", kind, name)
		}
	}
	if err := rows.Err(); err != nil {
		return BackupMetadata{}, err
	}
	for tbl := range expectedBackupTables {
		if !seenTables[tbl] {
			return BackupMetadata{}, fmt.Errorf("missing required table %q in admission.db", tbl)
		}
	}

	meta := BackupMetadata{SchemaVersion: BackupSchemaVersion}
	if err := db.QueryRowContext(ctx, `SELECT authority, prefix, audience FROM comlink_authority WHERE id=1`).Scan(&meta.Authority, &meta.Prefix, &meta.Audience); err != nil {
		return BackupMetadata{}, errors.New("missing comlink_authority row")
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN revoked=1 THEN 1 ELSE 0 END), 0) FROM comlink_subscribers`).Scan(&meta.SubscribersTotal, &meta.SubscribersRevoked); err != nil {
		return BackupMetadata{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM nex_identity_bindings`).Scan(&meta.BindingsTotal); err != nil {
		return BackupMetadata{}, err
	}
	if err := db.QueryRowContext(ctx, `SELECT messages_accepted FROM comlink_public_stats WHERE id=1`).Scan(&meta.MessagesAccepted); err != nil {
		return BackupMetadata{}, errors.New("missing comlink_public_stats row")
	}
	return meta, nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeFileSynced(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
