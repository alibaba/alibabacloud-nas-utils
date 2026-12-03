package mount

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/lock"
	"alinas-go/internal/netutil"
	"alinas-go/internal/stats"
	"alinas-go/internal/sys"
)

var deprecatedMountStateDirRE = regexp.MustCompile(`\.(\d{4,5})\+$`)

func isDeprecatedMountStateDir(dir string) bool {
	return deprecatedMountStateDirRE.MatchString(dir)
}

func isMounted(mountpoint string) bool {
	b, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	abs, _ := filepath.Abs(mountpoint)
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if fields[1] == mountpoint || fields[1] == abs {
			return true
		}
	}
	return false
}

func kernelUmount(mountpoint string) error {
	cmd := exec.Command("umount", mountpoint)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if !isMounted(mountpoint) {
		return nil
	}
	return fmt.Errorf("umount %s failed: %v, output: %s", mountpoint, err, strings.TrimSpace(string(out)))
}

func killProcessGroupByPID(pid int) error {
	if pid <= 0 {
		return nil
	}
	pgid, err := syscall.Getpgid(pid)
	if err != nil {
		if err == syscall.ESRCH {
			return nil
		}
		return syscall.Kill(pid, syscall.SIGTERM)
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
		if err == syscall.ESRCH {
			return nil
		}
		return syscall.Kill(pid, syscall.SIGTERM)
	}
	return nil
}

func Umount(mountpoint string, skipKernelUmount bool) error {
	stats.Init()
	stats.Record("main_start")
	defer func() {
		stats.DumpAll()
		stats.Record("main_end")
	}()

	if !skipKernelUmount {
		stats.Record("kernel_umount_start")
		if err := kernelUmount(mountpoint); err != nil {
			sys.Fatal(err.Error())
		}
		stats.Record("kernel_umount_end")
	}

	stateName, state, err := findStateFileByMountpoint("", mountpoint)
	if err != nil {
		if os.IsNotExist(err) {
			config.Log().Infof("No state file found for %s, nothing to clean up", mountpoint)
			return nil
		}
		return fmt.Errorf("find state file for %s failed: %w", mountpoint, err)
	}

	stateFileDir := consts.StateFileDir
	statePath := filepath.Join(stateFileDir, stateName)

	config.Log().Infof("Cleaning up TLS state for %s (state=%s, pid=%d, local_dns=%s, local_ip=%s)",
		mountpoint, stateName, state.PID, state.LocalDNS, state.LocalIP)

	if state.PID > 0 {
		if err := killProcessGroupByPID(state.PID); err != nil {
			config.Log().Warningf("Failed to kill process group %d: %v", state.PID, err)
		}
	}

	for _, f := range state.Files {
		config.Log().Debugf("Deleting %s", f)
		if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
			config.Log().Warningf("Failed to remove %s: %v", f, err)
		}
	}

	dnsLock, err := lock.LockDNS(stateFileDir)
	if err != nil {
		config.Log().Warningf("lock_dns failed: %v", err)
	} else {
		netutil.CleanupLocalDNS(state.LocalDNS, state.LocalIP, "")
		dnsLock.Close()
	}

	if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
		config.Log().Warningf("Failed to remove state file %s: %v", statePath, err)
	}

	if state.MountStateDir != "" && !isDeprecatedMountStateDir(state.MountStateDir) {
		mountStateDirAbs := filepath.Join(stateFileDir, state.MountStateDir)
		if info, err := os.Stat(mountStateDirAbs); err == nil && info.IsDir() {
			if err := os.RemoveAll(mountStateDirAbs); err != nil {
				config.Log().Warningf("Failed to remove mount state dir %s: %v", mountStateDirAbs, err)
			}
		}
	}

	config.Log().Infof("Successfully cleaned up TLS state for %s", mountpoint)
	return nil
}
