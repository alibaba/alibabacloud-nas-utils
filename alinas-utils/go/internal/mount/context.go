package mount

import (
	"fmt"
	"os"
	"strings"

	"alinas-go/internal/auth"
	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/sys"
)

type MountContext struct {
	Config       *config.SafeConfig
	InitSystem   string
	DNS          string
	FSID         string
	Path         string
	Mountpoint   string
	Credentials  *auth.Credentials
	Options      Options
}

func usage(out *os.File, exitCode int) {
	fmt.Fprintln(out, "Usage: mount.alinas [--version] [-h|--help] <mp_url> <mountpoint> [-o <options>]")
	fmt.Fprintln(out, "       mount.alinas umount <mountpoint>")
	os.Exit(exitCode)
}

func ParseArguments(args []string) (string, string, string, string, Options) {
	if len(args) >= 2 {
		for _, a := range args[1:] {
			if a == "-h" || a == "--help" {
				usage(os.Stdout, 0)
			}
		}
		for _, a := range args[1:] {
			if a == "--version" {
				fmt.Fprintf(os.Stdout, "%s Version: %s\n", args[0], sys.GetVersion())
				os.Exit(0)
			}
		}
	}

	device := ""
	mountpoint := ""
	options := Options{}

	if len(args) > 1 {
		device = args[1]
	}
	if len(args) > 2 {
		mountpoint = args[2]
	}
	if len(args) > 4 && args[3] == "-o" {
		options = ParseOptions(args[4])
	}

	if device == "" || mountpoint == "" {
		usage(os.Stderr, 1)
	}

	ValidateOptions(options)

	mpMatch := mpURLPattern.FindStringSubmatch(device)
	if mpMatch == nil {
		sys.Fatal(fmt.Sprintf("Invalid mount device when parse mountpoint url: %s", device))
	}
	mpURL := mpMatch[1]

	if _, ok := options["accesspoint"]; !ok && strings.HasPrefix(mpURL, "ap-") {
		options["accesspoint"] = strings.SplitN(mpURL, ".", 2)[0]
	}

	fsMatch := fsIDPattern.FindStringSubmatch(device)
	if fsMatch == nil {
		sys.Fatal(fmt.Sprintf("Invalid mount device: %s", device))
	}

	fsID := ""
	path := ""

	if _, ok := options["efc"]; ok {
		sys.Fatal("EFC mount mode is not supported by this build")
	} else {
		fsID = "alinas-" + strings.SplitN(fsMatch[1], ".nas.", 2)[0]
		path = fsMatch[2]
		if path == "" {
			path = "/"
		}
		if !strings.HasSuffix(mpURL, ".nas.aliyuncs.com") {
			sys.Fatal("Invalid mountpoint url: only aliyun NAS is supported")
		}
	}

	if _, ok := options["overlaybd_mount"]; ok {
		options["kernel_version_check"] = "none"
		options["trybind"] = "no"
		options["g_nonfuse_Enable"] = "true"
		udsPath := consts.StateFileDir + "/" + mountpoint + "/overlaybd.uds"
		_ = os.MkdirAll(udsPath[:strings.LastIndex(udsPath, "/")], 0o755)
		mountpoint = udsPath
	}

	return mpURL, fsID, path, mountpoint, options
}
