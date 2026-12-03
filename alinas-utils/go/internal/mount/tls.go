package mount

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/lock"
	"alinas-go/internal/netutil"
	"alinas-go/internal/stats"
	"alinas-go/internal/sys"
	"alinas-go/internal/tls"
)

type Tx struct {
	LocalDNS    string
	ConfigFile  string
	Process     *exec.Cmd
	Cmd         []string
	CertDetails *tls.CertDetails
}

func (t *Tx) Commit(configFile string, process *exec.Cmd, cmd []string, certDetails *tls.CertDetails) {
	t.ConfigFile = configFile
	t.Process = process
	t.Cmd = cmd
	t.CertDetails = certDetails
}

func isProcessAlive(p *os.Process) bool {
	if p == nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func killProcessGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	pgid, err := syscall.Getpgid(p.Pid)
	if err != nil {
		return p.Kill()
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
		return p.Kill()
	}
	return nil
}

func pollProxyProcessLoop(proxyName string, proxyProc *exec.Cmd, fsID string, done <-chan struct{}) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if !isProcessAlive(proxyProc.Process) {
				userMsg := fmt.Sprintf("Failed to initialize proxy %s for %s", proxyName, fsID)
				logMsg := fmt.Sprintf("Failed to start proxy %s for %s, process not alive",
					proxyName, fsID)
				sys.FatalError(userMsg, logMsg, 1)
			}
		}
	}
}

func StartTx(txName string, ctx *MountContext, stateFileDir string, setup func(*Tx) error) error {
	if stateFileDir == "" {
		stateFileDir = consts.StateFileDir
	}

	if _, ok := ctx.Options["no_start_watchdog"]; ok {
		config.Log().Warningf("No init system, no start watchdog")
	} else {
		sys.StartWatchdog(ctx.InitSystem)
	}

	if _, err := os.Stat(stateFileDir); os.IsNotExist(err) {
		_ = os.MkdirAll(stateFileDir, 0o755)
	}

	// Phase 1: Under alinasLock — allocate a unique loopback IP and claim
	// it with a placeholder state file. This is the only section that
	// truly needs mutual exclusion: it prevents two concurrent mounts from
	// picking the same loopback address. Everything else (DNS resolution,
	// certificate creation, stunnel startup, NFS mount) can safely run
	// outside the lock.
	stats.Record("lock_alinas_start")
	alinasLock, err := lock.LockAlinas(stateFileDir, consts.AlinasLock, 0)
	if err != nil {
		return fmt.Errorf("lock_alinas failed: %w", err)
	}
	stats.Record("lock_alinas_end")

	stats.Record("choose_proxy_addr_start")
	host, port := netutil.ChooseProxyAddr(ctx.Config, stateFileDir)
	stats.Record("choose_proxy_addr_end")

	localDNS, uuid := netutil.ComposeLocalDNSWithUUID(ctx.FSID, host, ctx.Options.Has("tls"))

	ctx.Options["proxy"] = host
	ctx.Options["proxy_port"] = fmt.Sprintf("%d", port)

	// Write a placeholder state file (pid=0) so that a concurrent mount
	// scanning state-file names won't reuse the same IP. The file will be
	// overwritten with the real PID and cert details after stunnel starts.
	tmpStateFile, err := WriteStateFile(localDNS, ctx, 0,
		nil, "", nil, stateFileDir, nil, uuid)
	alinasLock.Close()
	stats.Record("lock_alinas_released")
	if err != nil {
		return fmt.Errorf("write placeholder state file failed: %w", err)
	}

	// Phase 2: Outside alinasLock — DNS resolution, client address
	// detection, certificate creation, and stunnel startup. These can
	// proceed concurrently with other mounts.
	stats.Record("resolve_dns_start")
	nasIP := netutil.ResolveDNS(ctx.DNS)
	stats.Record("resolve_dns_end")

	ctx.Options["nas_ip"] = nasIP

	stats.Record("get_clientaddr_start")
	ctx.Options["clientaddr"] = netutil.GetClientAddr(ctx.DNS, nasIP)
	stats.Record("get_clientaddr_end")

	tx := &Tx{LocalDNS: localDNS}
	if err := setup(tx); err != nil {
		tmpPath := filepath.Join(stateFileDir, tmpStateFile)
		_ = os.Remove(tmpPath)
		return err
	}

	// Overwrite the placeholder with the real PID and cert details.
	if _, err := WriteStateFile(localDNS, ctx, tx.Process.Process.Pid,
		tx.Cmd, tx.ConfigFile, []string{tx.ConfigFile}, stateFileDir, tx.CertDetails, uuid); err != nil {
		_ = killProcessGroup(tx.Process.Process)
		tmpPath := filepath.Join(stateFileDir, tmpStateFile)
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write state file failed: %w", err)
	}

	done := make(chan struct{})
	go pollProxyProcessLoop(txName, tx.Process, ctx.FSID, done)

	mountErr := func() error {
		dnsLock, err := lock.LockDNS(stateFileDir)
		if err != nil {
			return fmt.Errorf("lock_dns failed: %w", err)
		}
		defer dnsLock.Close()
		stats.Record("setup_local_dns_start")
		if err := netutil.SetupLocalDNS(localDNS, host, ctx.Options, ""); err != nil {
			return fmt.Errorf("setup local dns failed: %w", err)
		}
		stats.Record("setup_local_dns_end")

		stats.Record("wait_proxy_ready_start")
		netutil.WaitForProxyReady(localDNS, host, port, 60)
		stats.Record("wait_proxy_ready_end")
		stats.Record("proxy_ready")

		stats.Record("nfs_mount_start")
		if err := MountNFSDirectly(localDNS, ctx.Path, ctx.Mountpoint, ctx.Options); err != nil {
			stats.Record("nfs_mount_end")
			return err
		}
		stats.Record("nfs_mount_end")
		return nil
	}()

	if mountErr != nil {
		close(done)
		_ = killProcessGroup(tx.Process.Process)
		tmpPath := filepath.Join(stateFileDir, tmpStateFile)
		_ = os.Remove(tmpPath)
		return mountErr
	}

	close(done)
	finalPath := filepath.Join(stateFileDir, tmpStateFile[1:])
	tmpPath := filepath.Join(stateFileDir, tmpStateFile)
	if rerr := os.Rename(tmpPath, finalPath); rerr != nil {
		config.Log().Errorf("Failed to rename state file %s -> %s: %v", tmpPath, finalPath, rerr)
	}
	return nil
}

func MountTLS(ctx *MountContext) {
	config.Log().Infof("Mount tls: fs=%s, dns=%s, path=%s, mp=%s, options=%s",
		ctx.FSID, ctx.DNS, ctx.Path, ctx.Mountpoint, formatOptions(SanitizeOptionsForLog(ctx.Options)))

	stats.Init()
	stats.Record("mount_start")
	err := StartTx("Stunnel", ctx, "", func(tx *Tx) error {
		stats.Record("bootstrap_tls_start")
		configFile, proc, cmd, certDetails := tls.BootstrapTLS(ctx.Config, ctx.FSID, ctx.Mountpoint, tx.LocalDNS, ctx.DNS, ctx.Credentials, ctx.Options, "")
		stats.Record("bootstrap_tls_end")
		tx.Commit(configFile, proc, cmd, certDetails)
		return nil
	})
	if err != nil {
		if me, ok := err.(*MountError); ok {
			sys.FatalError(me.Msg, me.Msg, me.ExitCode)
		}
		sys.Fatal(fmt.Sprintf("Fail to mount tls: %v", err))
	}
	stats.CompleteTLS(ctx.DNS, ctx.Mountpoint)
}

func formatOptions(o Options) string {
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[i] > keys[j] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		v := o[k]
		if v == "" {
			parts = append(parts, k)
		} else {
			parts = append(parts, fmt.Sprintf("%s=%s", k, v))
		}
	}
	return "map[" + strings.Join(parts, " ") + "]"
}
