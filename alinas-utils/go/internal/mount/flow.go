package mount

import (
	"fmt"
	"os"
	"strings"

	"alinas-go/internal/auth"
	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/stats"
	"alinas-go/internal/sys"
)

func Run(args []string) {
	stats.Init()
	stats.Record("main_start")
	stats.Record("mount_start")

	stats.Record("check_env_start")
	sys.CheckEnv()
	stats.Record("check_env_end")

	stats.Record("read_config_start")
	cfg, err := config.ReadConfig(consts.ConfigFile)
	if err != nil {
		sys.Fatal(fmt.Sprintf("Failed to read config: %v", err))
	}
	stats.Record("read_config_end")

	stats.Record("bootstrap_logging_start")
	if err := config.BootstrapLogging(cfg, ""); err != nil {
		sys.Fatal(fmt.Sprintf("Failed to init logging: %v", err))
	}
	stats.Record("bootstrap_logging_end")

	dnsName, fsID, path, mountpoint, options := ParseArguments(args)

	if (path != "" && strings.Contains(path, " ")) || (mountpoint != "" && strings.Contains(mountpoint, " ")) {
		sys.Fatal("Do not support space in path now")
	}

	config.Log().Infof("Mount request: options=%s dns_name=%s, fs_id=%s, path=%s, mountpoint=%s",
		formatOptions(SanitizeOptionsForLog(options)), dnsName, fsID, path, mountpoint)

	stats.Record("check_unsupported_options_start")
	CheckUnsupportedOptions(options)
	stats.Record("check_unsupported_options_end")

	stats.Record("get_init_system_start")
	initSystem := sys.GetInitSystem("")
	stats.Record("get_init_system_end")

	sys.CheckNetworkStatus(fsID, initSystem, options)

	stats.Record("get_credentials_start")
	creds := auth.GetAlinasSecurityCredentials(options)
	stats.Record("get_credentials_end")

	if _, err := os.Stat(consts.StateFileDir); os.IsNotExist(err) {
		_ = os.MkdirAll(consts.StateFileDir, 0o755)
	}

	sys.SaveMountpoint(dnsName)

	ctx := &MountContext{
		Config:      cfg,
		InitSystem: initSystem,
		DNS:         dnsName,
		FSID:        fsID,
		Path:        path,
		Mountpoint:  mountpoint,
		Credentials: creds,
		Options:     options,
	}

	if _, ok := options["efc"]; ok {
		sys.Fatal("EFC mount mode is not supported by this build")
	} else if _, ok := options["tls"]; ok {
		stats.Record("mount_tls_start")
		MountTLS(ctx)
		stats.Record("mount_tls_end")
	} else {
		stats.Record("mount_nfs_start")
		if err := MountNFSDirectly(dnsName, path, mountpoint, options); err != nil {
			if me, ok := err.(*MountError); ok {
				sys.FatalError(me.Msg, me.Msg, me.ExitCode)
			}
			sys.Fatal(err.Error())
		}
		stats.Record("mount_nfs_end")
	}

	stats.DumpAll()
	stats.Record("main_end")
}
