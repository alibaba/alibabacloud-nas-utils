package netutil

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/stats"
	"alinas-go/internal/sys"
)

func AtomicWriteHostfile(lines []string, hostfile, tmpdir string) error {
	f, err := os.CreateTemp(tmpdir, "alinas-hosts-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer func() {
		f.Close()
		_ = os.Remove(tmpPath)
	}()
	if _, err := f.WriteString(strings.Join(lines, "")); err != nil {
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, hostfile)
}

func SetupLocalDNS(dns, ip string, options map[string]string, hostfile string) error {
	config.Log().Infof("Setup dns: %s -> %s", dns, ip)
	if hostfile == "" {
		hostfile = "/etc/hosts"
	}

	if _, ok := options["no_atomic_move"]; ok {
		f, err := os.OpenFile(hostfile, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = fmt.Fprintf(f, "\n%s %s\n", ip, dns)
		return err
	}

	b, err := os.ReadFile(hostfile)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	lines = append(lines, fmt.Sprintf("\n%s %s\n", ip, dns))
	if err := AtomicWriteHostfile(lines, hostfile, "/tmp"); err != nil {
		config.Log().Warningf("atomic rename hosts from /tmp not work, %v", err)
		dir := hostfile[:strings.LastIndex(hostfile, "/")]
		if err2 := AtomicWriteHostfile(lines, hostfile, dir); err2 != nil {
			return err2
		}
	}
	return nil
}

func DNSEntryMatches(line, host, ip string) bool {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) != 2 {
		return false
	}
	return fields[0] == ip && fields[1] == host
}

func CleanupLocalDNS(host, ip, hostfile string) {
	if host == "" || ip == "" {
		return
	}
	if hostfile == "" {
		hostfile = "/etc/hosts"
	}
	config.Log().Infof("Cleanup dns: %s -> %s", host, ip)
	b, err := os.ReadFile(hostfile)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		config.Log().Warningf("read %s failed: %v", hostfile, err)
		return
	}
	lines := strings.Split(string(b), "\n")
	out := make([]string, 0, len(lines))
	changed := false
	for _, l := range lines {
		if DNSEntryMatches(l, host, ip) {
			changed = true
			continue
		}
		out = append(out, l)
	}
	if !changed {
		return
	}
	if err := AtomicWriteHostfile(out, hostfile, "/tmp"); err != nil {
		dir := hostfile[:strings.LastIndex(hostfile, "/")]
		if err2 := AtomicWriteHostfile(out, hostfile, dir); err2 != nil {
			config.Log().Warningf("atomic rename hosts from current dir not work, %v", err2)
		}
	}
}

// readStateFileNames returns the names of all entries in stateFileDir in a
// single syscall. Returns nil if the directory cannot be read.
func readStateFileNames(stateFileDir string) []string {
	entries, err := os.ReadDir(stateFileDir)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// ipIsUsedByNames reports whether ip is referenced by any of the pre-read
// state file names. An entry matches if its name has prefix ip+"-" or suffix
// ip (non-TLS naming: "fsID.ip"), or contains "."+ip+"-" (TLS naming:
// "fsID.tls.ip-uuid").
func ipIsUsedByNames(ip string, names []string) bool {
	prefix := ip + "-"
	tlsMid := "." + ip + "-"
	for _, name := range names {
		if strings.HasPrefix(name, prefix) ||
			strings.HasSuffix(name, ip) ||
			strings.Contains(name, tlsMid) {
			return true
		}
	}
	return false
}

func IPIsUsed(ip, stateFileDir string) bool {
	return ipIsUsedByNames(ip, readStateFileNames(stateFileDir))
}

func ChooseProxyAddr(cfg interface {
	GetInt(section, key string, def, minv, maxv int) int
}, stateFileDir string) (string, int) {
	if stateFileDir == "" {
		stateFileDir = consts.StateFileDir
	}
	port := cfg.GetInt(consts.ConfigSection, "proxy_port", consts.ProxyDefaultPort, 8000, 65535)
	// Read the state directory once and do in-memory lookups instead of
	// re-reading it for every loopback candidate (up to 64770 iterations).
	names := readStateFileNames(stateFileDir)
	for i := 1; i <= 255; i++ {
		for j := 1; j <= 254; j++ {
			ip := fmt.Sprintf("127.0.%d.%d", i, j)
			if ipIsUsedByNames(ip, names) {
				continue
			}
			l, err := net.Listen("tcp", fmt.Sprintf("%s:%d", ip, port))
			if err != nil {
				continue
			}
			l.Close()
			return ip, port
		}
	}
	sys.Fatal(fmt.Sprintf("Failed to find a loopback ip from 127.0.1.1 ~ 127.0.0.255.254 with port %d", port))
	return "", 0
}

func ResolveDNS(dns string) string {
	stats.Record("resolve_dns_internal_start")
	ips, err := net.LookupHost(dns)
	if err != nil || len(ips) == 0 {
		sys.Fatal(fmt.Sprintf("Failed to resolve dns: %s", dns))
	}
	stats.Record("resolve_dns_internal_end")
	return ips[0]
}

func GetClientAddr(dns, ip string) string {
	stats.Record("get_clientaddr_internal_start")
	conn, err := net.Dial("udp", fmt.Sprintf("%s:2049", ip))
	if err != nil {
		sys.Fatal(fmt.Sprintf("Connection to %s(%s) failed, please check the network", dns, ip))
	}
	defer conn.Close()
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		sys.Fatal(fmt.Sprintf("Connection to %s(%s) failed, please check the network", dns, ip))
	}
	stats.Record("get_clientaddr_internal_end")
	return localAddr.IP.String()
}

func IsProxyReady(ip string, port int) bool {
	// A TCP dial is a stronger readiness signal than parsing `ss` output:
	// it verifies the proxy is actually accepting connections, not just in
	// LISTEN state, and avoids forking bash+ss+grep (and recompiling a
	// regex) on every poll iteration.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func WaitForProxyReady(localDNS, proxyIP string, proxyPort, timeout int) {
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	sleep := time.Millisecond
	// Polling is now a cheap in-process net.Dial (no fork), so cap the
	// exponential backoff low. This bounds the overshoot between stunnel
	// becoming ready and the next dial attempt.
	const maxSleep = 8 * time.Millisecond
	for time.Now().Before(deadline) {
		if IsProxyReady(proxyIP, proxyPort) {
			return
		}
		time.Sleep(sleep)
		sleep *= 2
		if sleep > maxSleep {
			sleep = maxSleep
		}
	}
	sys.Fatal(fmt.Sprintf("Cannot start proxy for %s", localDNS))
}

func ComposeLocalDNSWithUUID(fsID, ip string, isTLS bool) (string, string) {
	if isTLS {
		return GenTLSLocalDNSWithUUID(fsID, ip)
	}
	return fmt.Sprintf("%s.%s", fsID, ip), ""
}

var uuidChars = []byte("abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")

func genShortUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	hexStr := fmt.Sprintf("%x", b)
	var uuid []byte
	for i := 0; i < 8; i++ {
		sub := hexStr[i*4 : i*4+4]
		var x int64
		_, _ = fmt.Sscanf(sub, "%x", &x)
		uuid = append(uuid, uuidChars[x%0x3E])
	}
	return string(uuid)
}

func GenTLSLocalDNSWithUUID(fsID, ip string) (string, string) {
	for {
		uuid := genShortUUID()
		localDNS := fmt.Sprintf("%s.tls.%s-%s", fsID, ip, uuid)
		stateFilePath := fmt.Sprintf("%s/%s", consts.StateFileDir, localDNS)
		if _, err := os.Stat(stateFilePath); os.IsNotExist(err) {
			return localDNS, uuid
		}
	}
}
