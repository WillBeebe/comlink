package endpoint

import (
	"os"
	"path/filepath"
	"syscall"
)

// LeaseProfile prevents two live handsets from registering one identity.
// The separate inode survives atomic profile updates; process exit releases it.
func LeaseProfile(path string) (func(), error) { return leaseProfile(path) }

func leaseProfile(path string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path+".session.lock", syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, newHandsetError(CodeInvalidConfig, false, 0, "lock", "cannot open private handset session lock", err)
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0077 != 0 || st.Uid != uint32(os.Getuid()) {
		syscall.Close(fd)
		return nil, newHandsetError(CodeInvalidConfig, false, 0, "lock", "unsafe handset session lock", nil)
	}
	if syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		syscall.Close(fd)
		return nil, newHandsetError(CodeLiveHandsetConflict, true, 0, "lock", "this identity already has a live handset; use its managed MCP connection", nil)
	}
	return func() { _ = syscall.Close(fd) }, nil
}
