package tls

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/stats"
	"alinas-go/internal/sys"
)

type StunnelGlobalConfig struct {
	Fips       string
	Foreground string
	Socket     []string
}

func defaultGlobalConfig() StunnelGlobalConfig {
	return StunnelGlobalConfig{
		Fips:       "no",
		Foreground: "yes",
		Socket:     []string{"l:SO_REUSEADDR=yes", "a:SO_BINDTODEVICE=lo"},
	}
}

type StunnelAlinasConfig struct {
	Client        string
	Accept        string
	Connect       string
	SSLVersion    string
	Renegotiation string
	TimeoutBusy   string
	TimeoutClose  string
	TimeoutIdle   string
	Delay         string
}

func defaultAlinasConfig() StunnelAlinasConfig {
	return StunnelAlinasConfig{
		Client:        "yes",
		Accept:        "%s:%s",
		Connect:       "%s:2049",
		SSLVersion:    "TLSv1.2",
		Renegotiation: "no",
		TimeoutBusy:   "20",
		TimeoutClose:  "0",
		TimeoutIdle:   "70",
		Delay:         "yes",
	}
}

type CertDetails struct {
	AccessPoint             string
	MountStateDir           string
	CommonName              string
	Region                  string
	CertificateCreationTime string
	Certificate             string
	PrivateKey              string
	FSID                    string
	CredentialsMethod       string
}

func serializeStunnelConfig(cfg map[string]interface{}, header string) []string {
	lines := []string{}
	if header != "" {
		lines = append(lines, "["+header+"]")
	}
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[i] > keys[j] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	for _, k := range keys {
		v := cfg[k]
		switch val := v.(type) {
		case []string:
			for _, item := range val {
				lines = append(lines, fmt.Sprintf("%s = %s", k, item))
			}
		case string:
			lines = append(lines, fmt.Sprintf("%s = %s", k, val))
		case int:
			lines = append(lines, fmt.Sprintf("%s = %d", k, val))
		default:
			lines = append(lines, fmt.Sprintf("%s = %v", k, val))
		}
	}
	return lines
}

func addStunnelCAOptions(alinasCfg map[string]interface{}, stunnelCAFile string) {
	if _, err := os.Stat(stunnelCAFile); os.IsNotExist(err) {
		sys.Fatal("Failed to find the alinas certificate authority file for verification")
	}
	alinasCfg["CAfile"] = stunnelCAFile
}

func isStunnelOptionSupported(stunnelOutput []string, option string) bool {
	for _, line := range stunnelOutput {
		if strings.HasPrefix(line, option) {
			return true
		}
	}
	config.Log().Warningf("stunnel does not support %q", option)
	return false
}

var (
	stunnelOptionsOnce        sync.Once
	stunnelCheckHostSupported bool
	stunnelOCSPAIASupported   bool
)

// stunnelBinaryModTime resolves the stunnel binary via PATH and returns its
// modification time. The mtime is used to invalidate the cross-process
// capability cache when the binary is replaced (e.g. upgraded).
func stunnelBinaryModTime() (time.Time, bool) {
	p, err := exec.LookPath("stunnel")
	if err != nil {
		return time.Time{}, false
	}
	fi, err := os.Stat(p)
	if err != nil {
		return time.Time{}, false
	}
	return fi.ModTime(), true
}

// loadStunnelCapsCache reads the persisted capability cache. It returns
// (checkHost, ocspaia, true) only if the cache exists and its recorded
// stunnel mtime matches expectedMtime; otherwise it reports a miss.
func loadStunnelCapsCache(expectedMtime time.Time) (bool, bool, bool) {
	path := filepath.Join(consts.StateFileDir, consts.StunnelCapsCacheFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return false, false, false
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) < 3 {
		return false, false, false
	}
	ns, err := strconv.ParseInt(strings.TrimSpace(lines[0]), 10, 64)
	if err != nil {
		return false, false, false
	}
	if !time.Unix(0, ns).Equal(expectedMtime) {
		return false, false, false
	}
	checkHost, err1 := strconv.ParseBool(strings.TrimSpace(lines[1]))
	ocspaia, err2 := strconv.ParseBool(strings.TrimSpace(lines[2]))
	if err1 != nil || err2 != nil {
		return false, false, false
	}
	return checkHost, ocspaia, true
}

// saveStunnelCapsCache persists the capability cache, keyed by the stunnel
// binary mtime. Write failures are ignored: a missing/stale cache simply
// forces the next caller to re-probe `stunnel -help`.
func saveStunnelCapsCache(mtime time.Time, checkHost, ocspaia bool) {
	path := filepath.Join(consts.StateFileDir, consts.StunnelCapsCacheFile)
	content := fmt.Sprintf("%d\n%s\n%s\n",
		mtime.UnixNano(),
		strconv.FormatBool(checkHost),
		strconv.FormatBool(ocspaia))
	_ = os.WriteFile(path, []byte(content), 0o644)
}

func getVersionSpecificStunnelOptions() (bool, bool) {
	// stunnel is a fixed binary on the host; its supported options do not
	// change across mounts in the same boot. Probe once per process and also
	// persist the result to disk (keyed by the binary mtime) so subsequent
	// mount invocations skip the `stunnel -help` fork entirely.
	stunnelOptionsOnce.Do(func() {
		mtime, ok := stunnelBinaryModTime()
		if ok {
			if ch, oc, hit := loadStunnelCapsCache(mtime); hit {
				stunnelCheckHostSupported = ch
				stunnelOCSPAIASupported = oc
				return
			}
		}
		c := exec.Command("stunnel", "-help")
		out, err := c.CombinedOutput()
		if err != nil {
			config.Log().Warningf("stunnel -help failed: %v", err)
		}
		lines := strings.Split(string(out), "\n")
		stunnelCheckHostSupported = isStunnelOptionSupported(lines, "checkHost")
		stunnelOCSPAIASupported = isStunnelOptionSupported(lines, "OCSPaia")
		if ok {
			saveStunnelCapsCache(mtime, stunnelCheckHostSupported, stunnelOCSPAIASupported)
		}
	})
	return stunnelCheckHostSupported, stunnelOCSPAIASupported
}

func WriteStunnelConfigFile(
	cfg *config.SafeConfig,
	stateFileDir, localDNS, tlsHost string, port int,
	dnsName string, verifyLevel int,
	logDir string,
	certDetails *CertDetails,
	tlsCiphers string,
) string {
	stats.Record("write_stunnel_config_start")
	defer stats.Record("write_stunnel_config_end")

	if logDir == "" {
		logDir = consts.LogDir
	}

	stunnelCAFile := consts.DefaultStunnelCAFile

	global := defaultGlobalConfig()
	globalCfg := map[string]interface{}{
		"fips":       global.Fips,
		"foreground": global.Foreground,
		"socket":     global.Socket,
	}
	if cfg.GetBool(consts.ConfigSection, "stunnel_debug_enabled", false) {
		globalCfg["debug"] = "debug"
		globalCfg["output"] = filepath.Join(logDir, fmt.Sprintf("%s.stunnel.log", localDNS))
	}

	alinas := defaultAlinasConfig()
	alinasCfg := map[string]interface{}{
		"client":        alinas.Client,
		"accept":        fmt.Sprintf("%s:%d", tlsHost, port),
		"connect":       fmt.Sprintf("%s:2049", dnsName),
		"sslVersion":    alinas.SSLVersion,
		"renegotiation": alinas.Renegotiation,
		"TIMEOUTbusy":   alinas.TimeoutBusy,
		"TIMEOUTclose":  alinas.TimeoutClose,
		"TIMEOUTidle":   alinas.TimeoutIdle,
		"delay":         alinas.Delay,
		"verify":        verifyLevel,
	}
	if verifyLevel > 0 {
		addStunnelCAOptions(alinasCfg, stunnelCAFile)
	}
	if certDetails != nil {
		alinasCfg["cert"] = certDetails.Certificate
		alinasCfg["key"] = certDetails.PrivateKey
	}
	if tlsCiphers != "" {
		alinasCfg["ciphers"] = tlsCiphers
	}

	checkHostSupported, ocspAIASupported := getVersionSpecificStunnelOptions()
	tlsControlsMessage := "WARNING: Your client lacks sufficient controls to properly enforce TLS. " +
		"Please upgrade stunnel, or disable \"%s\" in " + consts.ConfigFile + "."

	if cfg.GetBool(consts.ConfigSection, "stunnel_check_cert_hostname", false) {
		if checkHostSupported {
			alinasCfg["checkHost"] = dnsName
		} else {
			sys.Fatal(fmt.Sprintf(tlsControlsMessage, "stunnel_check_cert_hostname"))
		}
	}
	if cfg.GetBool(consts.ConfigSection, "stunnel_check_cert_validity", false) {
		if ocspAIASupported {
			alinasCfg["OCSPaia"] = "yes"
		} else {
			sys.Fatal(fmt.Sprintf(tlsControlsMessage, "stunnel_check_cert_validity"))
		}
	}
	if sys.SupportLibwrapConfig() {
		alinasCfg["libwrap"] = "no"
	}

	lines := append(serializeStunnelConfig(globalCfg, ""), serializeStunnelConfig(alinasCfg, "alinas")...)
	stunnelConfig := strings.Join(lines, "\n")
	config.Log().Debugf("Writing stunnel configuration:\n%s", stunnelConfig)

	configFile := filepath.Join(stateFileDir, fmt.Sprintf("stunnel-config.%s", localDNS))
	if err := os.WriteFile(configFile, []byte(stunnelConfig), 0o644); err != nil {
		sys.Fatal(fmt.Sprintf("Failed to write stunnel config file %s: %v", configFile, err))
	}
	return configFile
}
