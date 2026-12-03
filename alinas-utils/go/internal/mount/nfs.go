package mount

import (
	"fmt"
	"os/exec"
	"strings"

	"alinas-go/internal/config"
	"alinas-go/internal/stats"
)

type MountError struct {
	Msg      string
	ExitCode int
}

func (e *MountError) Error() string { return e.Msg }

func newMountError(format string, args ...interface{}) *MountError {
	return &MountError{
		Msg:      fmt.Sprintf(format, args...),
		ExitCode: 1,
	}
}

func MountNFSDirectly(remote, path, mountpoint string, options Options) error {
	stats.Record("mount_nfs_directly_internal_start")
	defer stats.Record("mount_nfs_directly_internal_end")

	mountPath := fmt.Sprintf("%s:%s", remote, path)
	opts := GetNFSMountOptions(options)
	mountCmd := GetMountCmd(opts)
	cmdLine := []string{mountCmd, mountPath, mountpoint, "-o", SerializeOptions(opts)}

	config.Log().Infof("Executing: %q", strings.Join(cmdLine, " "))

	stats.Record("nfs_mount_start")
	cmd := exec.Command(cmdLine[0], cmdLine[1:]...)
	out, err := cmd.CombinedOutput()
	stats.Record("nfs_mount_end")

	if err == nil {
		config.Log().Infof("Successfully mounted %s at %s", remote, mountpoint)
		return nil
	}

	exitCode := 1
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	errStr := strings.TrimSpace(string(out))
	return &MountError{
		Msg:      fmt.Sprintf("Failed to mount %s at %s: returncode=%d, stderr=%q", remote, mountpoint, exitCode, errStr),
		ExitCode: exitCode,
	}
}
