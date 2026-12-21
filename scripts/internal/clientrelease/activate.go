package clientrelease

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/WillBeebe/comlink/scripts/policy"
)

const NoticesName = "comlink-THIRD_PARTY_NOTICES.txt"

func owned(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && info.Mode().Perm()&0o022 == 0
}

// IsSafeParentDir accepts missing directories and directories owned by the
// current user. Callers check each component before creating missing ones.
func IsSafeParentDir(path string) bool {
	info, err := os.Lstat(path)
	return os.IsNotExist(err) || err == nil && info.IsDir() && owned(info)
}

func safeFile(info os.FileInfo, executable bool) bool {
	return info.Mode().IsRegular() && owned(info) && (!executable || info.Mode().Perm()&0o111 != 0)
}

// CheckTarget runs before any install work. Activate repeats the check with
// the actual staged digest before touching the installed client.
func CheckTarget(target string, reuse, upgrade bool) error {
	_, _, err := targetAction(target, "", reuse, upgrade)
	return err
}

func targetAction(target, digest string, reuse, upgrade bool) (policy.TargetActionTag, string, error) {
	if os.Geteuid() == 0 || !filepath.IsAbs(target) || !IsSafeParentDir(filepath.Dir(target)) {
		return 0, "", errors.New("unsafe client install directory or user")
	}
	info, err := os.Lstat(target)
	if err != nil && !os.IsNotExist(err) {
		return 0, "", err
	}
	safe := info == nil || safeFile(info, true)
	var old string
	if info != nil && safe && digest != "" {
		old, err = SHA256File(target)
		if err != nil {
			return 0, "", err
		}
	}
	action, err := policy.EvaluateExistingTarget(info != nil, info != nil && info.Mode()&os.ModeSymlink != 0, safe, old == digest, reuse, upgrade)
	if err != nil {
		return 0, "", err
	}
	if reason, refused := action.TargetRefuseReason(); refused {
		return 0, "", errors.New(reason.String())
	}
	return action.Tag(), old, nil
}

// Preserve an existing backup only when it exactly matches this installation.
func backupFile(src, backup string, executable bool) error {
	if err := os.Link(src, backup); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(backup)
	if err != nil || !safeFile(info, executable) {
		return errors.New("unsafe rollback file")
	}
	before, err := SHA256File(src)
	if err != nil {
		return err
	}
	after, err := SHA256File(backup)
	if err != nil || before != after {
		return errors.New("rollback file differs from the installed file")
	}
	return nil
}

// Activate installs a verified handset staged privately on the target device.
// The matching notices must be beside the staged binary. It never touches a
// profile or starts a receiver.
func Activate(target, stagedBinary string, reuse, upgrade bool) (string, error) {
	stagedNotice := filepath.Join(filepath.Dir(stagedBinary), NoticesName)
	for _, path := range []string{stagedBinary, stagedNotice} {
		info, err := os.Lstat(path)
		if err != nil || !safeFile(info, path == stagedBinary) {
			return "", fmt.Errorf("missing or unsafe staged file %s", filepath.Base(path))
		}
	}
	digest, err := SHA256File(stagedBinary)
	if err != nil {
		return "", err
	}
	action, old, err := targetAction(target, digest, reuse, upgrade)
	if err != nil {
		return "", err
	}
	if action == policy.TargetActionTagTargetReuseExisting {
		return "reused", nil
	}

	notice := filepath.Join(filepath.Dir(target), NoticesName)
	prevNotice, err := os.Lstat(notice)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if prevNotice != nil && !safeFile(prevNotice, false) {
		return "", errors.New("unsafe installed notices")
	}
	if action == policy.TargetActionTagTargetInstallFresh {
		if err := os.Link(stagedBinary, target); err != nil {
			return "", err
		}
		// Never overwrite unrelated files left by a previous installation.
		if err := backupFile(stagedNotice, notice, false); err != nil {
			return "", errors.Join(err, os.Remove(target))
		}
		return "installed", nil
	}
	if action != policy.TargetActionTagTargetUpgradeExisting {
		return "", errors.New("unexpected install verdict")
	}
	backup := target + ".previous-" + old[:16]
	if err := backupFile(target, backup, true); err != nil {
		return "", err
	}
	if prevNotice != nil {
		if err := backupFile(notice, backup+"-THIRD_PARTY_NOTICES.txt", false); err != nil {
			return "", err
		}
	}
	if current, err := SHA256File(target); err != nil || current != old {
		return "", errors.New("installed client changed during upgrade")
	}
	if err := os.Rename(stagedBinary, target); err != nil {
		return "", err
	}
	if err := os.Rename(stagedNotice, notice); err != nil {
		return "", errors.Join(err, os.Rename(backup, target))
	}
	return "upgraded", nil
}
