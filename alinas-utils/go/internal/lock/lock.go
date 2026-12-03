package lock

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"alinas-go/internal/consts"
)

type FileLock struct {
	fd   int
	path string
}

func newPath(fileDir, name string) string {
	return filepath.Join(fileDir, name)
}

func Lock(fileDir, name string, timeout time.Duration) (*FileLock, error) {
	path := newPath(fileDir, name)
	if timeout == 0 {
		fd, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			return nil, err
		}
		if err := syscall.Flock(int(fd.Fd()), syscall.LOCK_EX); err != nil {
			fd.Close()
			return nil, err
		}
		return &FileLock{fd: int(fd.Fd()), path: path}, nil
	}
	start := time.Now()
	for {
		if time.Since(start) > timeout {
			return nil, fmt.Errorf("lock_file timeout, path:%s", path)
		}
		fd, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
		if err != nil {
			return nil, err
		}
		if err := syscall.Flock(int(fd.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
			return &FileLock{fd: int(fd.Fd()), path: path}, nil
		}
		fd.Close()
		if errno, ok := err.(syscall.Errno); ok {
			if errno != syscall.EAGAIN && errno != syscall.EACCES {
				return nil, err
			}
		} else {
			return nil, err
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (l *FileLock) Close() error {
	if l == nil || l.fd <= 0 {
		return nil
	}
	if err := syscall.Flock(l.fd, syscall.LOCK_UN); err != nil {
		return err
	}
	return syscall.Close(l.fd)
}

type AlinasLock struct {
	FileLock
}

func LockAlinas(fileDir string, lockType string, timeout time.Duration) (*AlinasLock, error) {
	if fileDir == "" {
		fileDir = consts.StateFileDir
	}
	if lockType == "" {
		lockType = consts.AlinasLock
	}
	fl, err := Lock(fileDir, lockType, timeout)
	if err != nil {
		return nil, err
	}
	return &AlinasLock{FileLock: *fl}, nil
}

type DNSLock struct {
	FileLock
}

func LockDNS(fileDir string) (*DNSLock, error) {
	if fileDir == "" {
		fileDir = consts.StateFileDir
	}
	fl, err := Lock(fileDir, consts.DNSLock, 0)
	if err != nil {
		return nil, err
	}
	return &DNSLock{FileLock: *fl}, nil
}
