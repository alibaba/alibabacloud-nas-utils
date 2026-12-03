package sys

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/stats"
)

func FatalError(userMessage string, logMessage string, exitCode int) {
	if logMessage == "" {
		logMessage = userMessage
	}
	fmt.Fprintln(os.Stderr, userMessage)
	config.Log().Errorf("%s", logMessage)
	os.Exit(exitCode)
}

func Fatal(userMessage string) {
	FatalError(userMessage, userMessage, 1)
}

func AssertRoot() {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "only root can run mount.alinas")
		os.Exit(1)
	}
}

func AssertPy3() {
}

func CheckEnv() {
	AssertRoot()
	AssertPy3()
	if err := os.Unsetenv("LD_PRELOAD"); err != nil {
		// best-effort
	}
}

func GetSystemReleaseVersion() string {
	b, err := os.ReadFile(consts.SystemReleasePath)
	if err == nil {
		return strings.TrimSpace(string(b))
	}
	config.Log().Debugf("Unable to read %s: %v", consts.SystemReleasePath, err)

	b, err = os.ReadFile(consts.OSReleasePath)
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				val := strings.TrimSpace(strings.TrimPrefix(line, "PRETTY_NAME="))
				val = strings.Trim(val, "\"")
				return val
			}
		}
	} else {
		config.Log().Debugf("Unable to read %s: %v", consts.OSReleasePath, err)
	}
	return "unknown"
}

func GetSystemReleaseID() (string, string) {
	systemID := "unknown"
	systemVersionID := "unknown"
	b, err := os.ReadFile(consts.OSReleasePath)
	if err != nil {
		config.Log().Debugf("Unable to read %s: %v", consts.OSReleasePath, err)
		return systemID, systemVersionID
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			systemID = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "ID=")), "\"")
		}
		if strings.HasPrefix(line, "VERSION_ID=") {
			systemVersionID = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "VERSION_ID=")), "\"")
		}
	}
	return systemID, systemVersionID
}

func SupportLibwrapConfig() bool {
	release := GetSystemReleaseVersion()
	for _, r := range consts.SkipNoLibwrapReleases {
		if strings.Contains(release, r) {
			return false
		}
	}
	systemID, systemVersionID := GetSystemReleaseID()
	if versions, ok := consts.SkipNoLibwrapReleaseIDs[systemID]; ok {
		if versions[systemVersionID] {
			return false
		}
	}
	return true
}

func GetInitSystemByComm(commFile string) string {
	b, err := os.ReadFile(commFile)
	if err != nil {
		config.Log().Warningf("Unable to read %s: %v", commFile, err)
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func GetInitSystem(commFile string) string {
	if commFile == "" {
		commFile = "/proc/1/comm"
	}
	if _, err := os.Stat(commFile); err != nil {
		config.Log().Debugf("comm file %s not exist, fallback to init", commFile)
		return "init"
	}
	initSystem := GetInitSystemByComm(commFile)
	config.Log().Debugf("Identified init system: %s", initSystem)
	return initSystem
}

func StartWatchdog(initSystem string) {
	stats.Record("start_watchdog_internal_start")
	defer stats.Record("start_watchdog_internal_end")

	switch initSystem {
	case "init":
		out, err := exec.Command("/sbin/status", consts.WatchdogService).CombinedOutput()
		if err != nil {
			config.Log().Warningf("/sbin/status %s failed: %v out=%s", consts.WatchdogService, err, out)
		}
		if strings.Contains(string(out), "stop") {
			cmd := exec.Command("/sbin/start", consts.WatchdogService)
			cmd.Stdout = nil
			cmd.Stderr = nil
			_ = cmd.Run()
		} else if strings.Contains(string(out), "start") {
			config.Log().Debugf("%s is already running", consts.WatchdogService)
		}
	case "systemd":
		rc := exec.Command("systemctl", "is-active", "--quiet", consts.WatchdogService).Run()
		if rc == nil {
			config.Log().Debugf("%s is already running", consts.WatchdogService)
			return
		}
		cmd := exec.Command("systemctl", "start", consts.WatchdogService)
		cmd.Stdout = nil
		cmd.Stderr = nil
		if err := cmd.Run(); err != nil {
			FatalError(
				fmt.Sprintf("Could not start %s, systemctl start failed: %v", consts.WatchdogService, err),
				"", 1)
		}
	default:
		FatalError(
			fmt.Sprintf("Could not start %s, unrecognized init system %q", consts.WatchdogService, initSystem),
			"", 1)
	}
}

func CheckNetworkStatus(fsID, initSystem string, options map[string]string) {
	if _, ok := options["umount_flag"]; ok {
		return
	}
	if v, ok := options["netcheck"]; ok && v == "none" {
		config.Log().Debugf("Not testing network")
		return
	}
	if initSystem != "systemd" {
		config.Log().Debugf("Not testing network on non-systemd init systems")
		return
	}
	stats.Record("systemctl_network_check_start")
	// `is-active --quiet` has identical pass/fail semantics to `status`
	// (exit 0 only when the unit is active) but skips assembling the full
	// status text, roughly halving the systemctl invocation cost.
	cmd := exec.Command("systemctl", "is-active", "--quiet", "network.target")
	cmd.Stdout = nil
	cmd.Stderr = nil
	rc := cmd.Run()
	stats.Record("systemctl_network_check_end")
	if rc != nil {
		FatalError(
			fmt.Sprintf("Failed to mount %s because the network was not yet available, add \"_netdev\" to your mount options", fsID),
			"", 0)
	}
}

var (
	versionOnce  sync.Once
	cachedVersion string
)

// detectInstalledVersion queries the package manager for the installed
// version of aliyun-alinas-utils. It uses direct single-command queries
// instead of a bash pipeline, and only forks when the package manager binary
// actually exists. On Debian/Ubuntu this no longer falls back to running
// `yum` (which is absent or slow), avoiding a wasted ~100ms fork.
func detectInstalledVersion() string {
	const pkg = "aliyun-alinas-utils"
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		out, err := exec.Command("dpkg-query", "-W", "-f=${Version}", pkg).Output()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
		return ""
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		out, err := exec.Command("rpm", "-q", "--qf", "%{VERSION}", pkg).Output()
		if err == nil {
			return strings.TrimSpace(string(out))
		}
		return ""
	}
	return ""
}

func GetVersion() string {
	versionOnce.Do(func() {
		if v := detectInstalledVersion(); v != "" {
			cachedVersion = v
		} else {
			cachedVersion = consts.Version
		}
	})
	return cachedVersion
}

func NowUTC() time.Time {
	return time.Now().UTC()
}

func SaveMountpoint(mountpoint string) {
	if mountpoint == "" {
		return
	}
	validPattern := regexp.MustCompile(`^(?P<fsid>[-0-9a-z]+)-[0-9a-z]+\.(?P<region>[-0-9a-z]+)\.(?:\w+\.aliyuncs|cpfs)\.com`)
	if !validPattern.MatchString(mountpoint) {
		return
	}
	if err := os.MkdirAll("/etc/aliyun/alinas", 0o755); err != nil {
		config.Log().Errorf("Fail to create dir for last-mountpoint: %v", err)
		return
	}
	if _, err := os.Stat(consts.LastMountpointFilePath); err == nil {
		_ = os.Truncate(consts.LastMountpointFilePath, 0)
	}
	if err := os.WriteFile(consts.LastMountpointFilePath, []byte(mountpoint), 0o644); err != nil {
		config.Log().Errorf("Fail to save mountpoint: %v", err)
	}
}
