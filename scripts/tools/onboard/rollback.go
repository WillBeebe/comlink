package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Temporary rollback links live on each target's filesystem. All local
// setup writers use exclusive-create or atomic replacement. Profile keys,
// unrelated files and installer backups are never part of this transaction.
type fileChange struct {
	path, backup  string
	before, after os.FileInfo
}
type fileChanges []fileChange

func (changes *fileChanges) apply(write func() error, paths ...string) error {
	start := len(*changes)
	for _, path := range paths {
		st, err := os.Lstat(path)
		edit := fileChange{path: path, before: st}
		if err == nil {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
				return fmt.Errorf("unsafe existing %s", filepath.Base(path))
			}
			dir, err := os.MkdirTemp(filepath.Dir(path), ".onboard-rollback-")
			if err != nil {
				return err
			}
			edit.backup = filepath.Join(dir, "previous")
			if err = os.Link(path, edit.backup); err != nil {
				os.Remove(dir)
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		*changes = append(*changes, edit)
	}
	err := write()
	for i := start; i < len(*changes); i++ {
		edit := &(*changes)[i]
		now, statErr := os.Lstat(edit.path)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return errors.Join(err, statErr)
		}
		if now != nil && (edit.before == nil || !os.SameFile(edit.before, now)) {
			edit.after = now
		}
	}
	return err
}

func (changes fileChanges) finish(commit bool) error {
	var failures []error
	for i := len(changes) - 1; i >= 0; i-- {
		p := changes[i]
		if !commit && p.after != nil {
			now, err := os.Lstat(p.path)
			switch {
			case err != nil || !now.Mode().IsRegular() || !os.SameFile(now, p.after) || now.Size() != p.after.Size() || now.ModTime() != p.after.ModTime():
				err = fmt.Errorf("concurrent change to %s", p.path)
			case p.before == nil:
				err = os.Remove(p.path)
			default:
				err = os.Rename(p.backup, p.path)
			}
			if err != nil {
				failures = append(failures, fmt.Errorf("rollback incomplete for %s (backup %s): %w", p.path, p.backup, err))
				continue
			}
		}
		if p.backup != "" {
			if err := os.RemoveAll(filepath.Dir(p.backup)); err != nil {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}
