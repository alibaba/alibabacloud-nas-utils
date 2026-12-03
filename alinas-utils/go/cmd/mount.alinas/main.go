package main

import (
	"fmt"
	"os"
	"strings"

	"alinas-go/internal/mount"
	"alinas-go/internal/sys"
)

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  mount.alinas [--version] [-h|--help] <mp_url> <mountpoint> [-o <options>]")
	fmt.Fprintln(os.Stderr, "  mount.alinas umount [--cleanup-only] <mountpoint>")
	os.Exit(1)
}

func main() {
	args := os.Args

	if len(args) >= 2 {
		switch args[1] {
		case "-h", "--help":
			fmt.Fprintln(os.Stdout, "Usage:")
			fmt.Fprintln(os.Stdout, "  mount.alinas [--version] [-h|--help] <mp_url> <mountpoint> [-o <options>]")
			fmt.Fprintln(os.Stdout, "  mount.alinas umount [--cleanup-only] <mountpoint>")
			os.Exit(0)
		case "--version":
			fmt.Fprintf(os.Stdout, "%s Version: %s\n", args[0], sys.GetVersion())
			os.Exit(0)
		case "umount":
			if len(args) < 3 {
				usage()
			}
			sys.AssertRoot()
			mountpoint := ""
			skipKernelUmount := false
			for _, a := range args[2:] {
				if a == "--cleanup-only" {
					skipKernelUmount = true
					continue
				}
				if strings.HasPrefix(a, "-") {
					fmt.Fprintf(os.Stderr, "Unknown option: %s\n", a)
					usage()
				}
				if mountpoint == "" {
					mountpoint = a
				} else {
					fmt.Fprintf(os.Stderr, "Too many arguments\n")
					usage()
				}
			}
			if mountpoint == "" {
				usage()
			}
			if err := mount.Umount(mountpoint, skipKernelUmount); err != nil {
				sys.Fatal(err.Error())
			}
			return
		}
	}

	mount.Run(args)
}
