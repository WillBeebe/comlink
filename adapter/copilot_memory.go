package adapter

import (
	"errors"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// Default virtual session filesystem limits.
const (
	DefaultMemoryFSMaxBytes   = 8 * 1024 * 1024
	DefaultMemoryFSMaxEntries = 256
	maxVirtualPathLen         = 4096
)

// VirtualFileInfo holds metadata for an in-memory virtual session entry.
type VirtualFileInfo struct {
	IsFile bool
	IsDir  bool
	Size   int64
	Mtime  time.Time
	Ctime  time.Time
}

// VirtualDirEntry represents one directory child and its type ("file" or "directory").
type VirtualDirEntry struct {
	Name string
	Type string
}

// BoundedMemoryFS is a bounded, per-worker virtual session filesystem that
// never touches the host filesystem.
type BoundedMemoryFS struct {
	MaxBytes   int
	MaxEntries int

	mu     sync.Mutex
	files  map[string]string
	dirs   map[string]bool
	closed bool
}

// NewBoundedMemoryFS constructs a fresh BoundedMemoryFS with default limits.
func NewBoundedMemoryFS() *BoundedMemoryFS {
	return &BoundedMemoryFS{
		MaxBytes:   DefaultMemoryFSMaxBytes,
		MaxEntries: DefaultMemoryFSMaxEntries,
		files:      make(map[string]string),
		dirs: map[string]bool{
			"/":              true,
			"/workspace":     true,
			"/session-state": true,
		},
	}
}

// Clear wipes all virtual files/directories and marks the filesystem closed.
func (fs *BoundedMemoryFS) Clear() {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.files = make(map[string]string)
	fs.dirs = make(map[string]bool)
	fs.closed = true
}

// FileCount returns the number of stored virtual files.
func (fs *BoundedMemoryFS) FileCount() int {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return len(fs.files)
}

// EntryCount returns the total number of stored virtual files and directories.
func (fs *BoundedMemoryFS) EntryCount() int {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return len(fs.files) + len(fs.dirs)
}

func (fs *BoundedMemoryFS) cleanPathLocked(p string) (string, error) {
	if fs.closed || !strings.HasPrefix(p, "/") || len(p) > maxVirtualPathLen || strings.ContainsRune(p, '\x00') {
		return "", errors.New("invalid virtual path")
	}
	return path.Clean(p), nil
}

func (fs *BoundedMemoryFS) checkLimitsLocked(files map[string]string, dirs map[string]bool) error {
	if len(files)+len(dirs) > fs.MaxEntries {
		return errors.New("virtual session capacity exceeded")
	}
	totalBytes := 0
	for _, v := range files {
		totalBytes += len(v)
	}
	if totalBytes > fs.MaxBytes {
		return errors.New("virtual session capacity exceeded")
	}
	return nil
}

// ReadFile returns the contents of a virtual file.
func (fs *BoundedMemoryFS) ReadFile(p string) (string, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return "", err
	}
	content, ok := fs.files[cp]
	if !ok {
		return "", os.ErrNotExist
	}
	return content, nil
}

// WriteFile atomically creates parent directories and writes content to p.
func (fs *BoundedMemoryFS) WriteFile(p, content string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return fs.writeFileLocked(p, content)
}

func (fs *BoundedMemoryFS) writeFileLocked(p, content string) error {
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return err
	}
	if fs.dirs[cp] {
		return errors.New("invalid virtual file")
	}
	dirs := make(map[string]bool, len(fs.dirs))
	for k, v := range fs.dirs {
		dirs[k] = v
	}
	parent := path.Dir(cp)
	for !dirs[parent] {
		if _, isFile := fs.files[parent]; isFile {
			return errors.New("file is not directory")
		}
		dirs[parent] = true
		parent = path.Dir(parent)
	}
	files := make(map[string]string, len(fs.files)+1)
	for k, v := range fs.files {
		files[k] = v
	}
	files[cp] = content
	if err := fs.checkLimitsLocked(files, dirs); err != nil {
		return err
	}
	fs.files = files
	fs.dirs = dirs
	return nil
}

// AppendFile atomically appends content to virtual file p.
func (fs *BoundedMemoryFS) AppendFile(p, content string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return err
	}
	return fs.writeFileLocked(cp, fs.files[cp]+content)
}

// Exists reports whether p exists as a virtual file or directory.
func (fs *BoundedMemoryFS) Exists(p string) (bool, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return false, err
	}
	_, isFile := fs.files[cp]
	return isFile || fs.dirs[cp], nil
}

// Stat returns metadata for a virtual file or directory.
func (fs *BoundedMemoryFS) Stat(p string) (VirtualFileInfo, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return VirtualFileInfo{}, err
	}
	content, isFile := fs.files[cp]
	isDir := fs.dirs[cp]
	if !isFile && !isDir {
		return VirtualFileInfo{}, os.ErrNotExist
	}
	now := time.Now().UTC()
	return VirtualFileInfo{
		IsFile: isFile,
		IsDir:  isDir,
		Size:   int64(len(content)),
		Mtime:  now,
		Ctime:  now,
	}, nil
}

// Mkdir atomically creates a virtual directory (and parents if recursive).
func (fs *BoundedMemoryFS) Mkdir(p string, recursive bool) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return err
	}
	if _, isFile := fs.files[cp]; isFile {
		return errors.New("file is not directory")
	}
	dirs := make(map[string]bool, len(fs.dirs)+1)
	for k, v := range fs.dirs {
		dirs[k] = v
	}
	cur := cp
	for !dirs[cur] {
		if _, isFile := fs.files[cur]; isFile {
			return errors.New("file is not directory")
		}
		dirs[cur] = true
		cur = path.Dir(cur)
		if !recursive && !dirs[cur] {
			return os.ErrNotExist
		}
	}
	if err := fs.checkLimitsLocked(fs.files, dirs); err != nil {
		return err
	}
	fs.dirs = dirs
	return nil
}

// Readdir lists sorted immediate child names of virtual directory p.
func (fs *BoundedMemoryFS) Readdir(p string) ([]string, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return nil, err
	}
	if !fs.dirs[cp] {
		return nil, os.ErrNotExist
	}
	return fs.readdirLocked(cp), nil
}

func (fs *BoundedMemoryFS) readdirLocked(cp string) []string {
	seen := make(map[string]bool)
	for k := range fs.dirs {
		if k != cp && path.Dir(k) == cp {
			seen[path.Base(k)] = true
		}
	}
	for k := range fs.files {
		if k != cp && path.Dir(k) == cp {
			seen[path.Base(k)] = true
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ReaddirWithTypes lists sorted immediate children with "file" or "directory" types.
func (fs *BoundedMemoryFS) ReaddirWithTypes(p string) ([]VirtualDirEntry, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return nil, err
	}
	if !fs.dirs[cp] {
		return nil, os.ErrNotExist
	}
	names := fs.readdirLocked(cp)
	out := make([]VirtualDirEntry, 0, len(names))
	for _, name := range names {
		typ := "file"
		if fs.dirs[path.Join(cp, name)] {
			typ = "directory"
		}
		out = append(out, VirtualDirEntry{Name: name, Type: typ})
	}
	return out, nil
}

// Rm removes a virtual file or directory (refusing root "/").
func (fs *BoundedMemoryFS) Rm(p string, recursive, force bool) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	cp, err := fs.cleanPathLocked(p)
	if err != nil {
		return err
	}
	if cp == "/" {
		return errors.New("virtual root removal refused")
	}
	_, isFile := fs.files[cp]
	if !isFile && !fs.dirs[cp] {
		if force {
			return nil
		}
		return os.ErrNotExist
	}
	prefix := cp + "/"
	if !recursive {
		for k := range fs.dirs {
			if strings.HasPrefix(k, prefix) {
				return errors.New("directory not empty")
			}
		}
		for k := range fs.files {
			if strings.HasPrefix(k, prefix) {
				return errors.New("directory not empty")
			}
		}
	}
	for k := range fs.files {
		if k == cp || strings.HasPrefix(k, prefix) {
			delete(fs.files, k)
		}
	}
	for k := range fs.dirs {
		if k == cp || strings.HasPrefix(k, prefix) {
			delete(fs.dirs, k)
		}
	}
	return nil
}

// Rename atomically renames virtual file src to dest.
func (fs *BoundedMemoryFS) Rename(src, dest string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	csrc, err := fs.cleanPathLocked(src)
	if err != nil {
		return err
	}
	cdest, err := fs.cleanPathLocked(dest)
	if err != nil {
		return err
	}
	if csrc == cdest {
		_, isFile := fs.files[csrc]
		if !isFile && !fs.dirs[csrc] {
			return os.ErrNotExist
		}
		return nil
	}
	content, isFile := fs.files[csrc]
	if !isFile || fs.dirs[cdest] {
		return errors.New("only virtual file rename supported")
	}
	if err := fs.writeFileLocked(cdest, content); err != nil {
		return err
	}
	delete(fs.files, csrc)
	return nil
}
