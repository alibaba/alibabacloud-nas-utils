package consts

const (
	Version = "unknown"
	Service = "aliyun-alinas"
	RPMName = "alinas-utils"

	ProxyDefaultPort = 12049

	ConfigFile          = "/etc/aliyun/alinas/alinas-utils.conf"
	ConfigSection      = "mount"
	ClientInfoSection  = "client-info"
	ClientSourceStrLenLimit = 100
	DefaultUnknownValue    = "unknown"
	DefaultTimeout         = 0.05

	LastMountpointFilePath = "/etc/aliyun/alinas/last-mountpoint"

	LogDir  = "/var/log/aliyun/alinas"
	LogFile = "mount.log"

	StateFileDir      = "/var/run/alinas"
	StateSign         = "sign"
	AlinasLock        = "alinas.lock"
	DNSLock           = "dns.lock"
	PrivateKeyFile    = "/etc/aliyun/alinas/privateKey.pem"

	StunnelCapsCacheFile = ".stunnel-caps"

	DefaultRAMConfigFile = "/etc/aliyun/alinas/.credentials"
	RAMConfigSection     = "NASCredentials"

	CAConfigBody = `dir = %s
RANDFILE = $dir/database/.rand

[ ca ]
default_ca = local_ca

[ local_ca ]
database = $dir/database/index.txt
serial = $dir/database/serial
private_key = %s
cert = $dir/certificate.pem
new_certs_dir = $dir/certs
default_md = sha256
preserve = no
policy = alinasPolicy
x509_extensions = v3_ca

[ alinasPolicy ]
CN = supplied

[ req ]
prompt = no
distinguished_name = req_distinguished_name

[ req_distinguished_name ]
CN = %s

%s

%s

%s
`

	Algorithm       = "ALIYUN4-HMAC-SHA256"
	Aliyun4Request  = "aliyun4_request"
	HTTPRequestMethod = "GET"
	CanonicalURI      = "/"

	NotBeforeMins      = 15
	NotAfterHours      = 3
	DateOnlyFormat     = "20060102"
	SigV4DateTimeFormat = "20060102T150405Z"
	CertDatetimeFormat = "060102150405Z"

	DefaultStunnelVerifyLevel = 2
	DefaultStunnelCAFile       = "/etc/aliyun/alinas/alinas-utils.crt"
	DefaultStunnelTLSCiphers   = "AES256-GCM-SHA384"
	DefaultAlitimeout          = 180

	NormalUmount = 0
	ForceUmount  = 1

	BindTag = "bindtag"

	WatchdogBinName  = "aliyun-alinas-mount-watchdog"
	WatchdogService  = "aliyun-alinas-mount-watchdog"

	SystemReleasePath   = "/etc/system-release"
	OSReleasePath        = "/etc/os-release"
	RHEL8ReleaseName     = "Red Hat Enterprise Linux release 8"
	CentOS8ReleaseName   = "CentOS Linux release 8"
	AlibabaCloud3Release = "Alibaba Cloud Linux release 3 (Soaring Falcon)"
	AlibabaCloud3Lifsea  = "Alibaba Cloud Linux Lifsea (ContainerOS) release 3"

	WatchdogBinPath = "/usr/bin/" + WatchdogBinName
)

var (
	AlinasOnlyOptions = []string{
		"tls", "proxy", "proxy_port", "nas_ip", "direct", "verify",
		"alitimeo", "trybind", "upgrade", "netcheck", "flagcheck",
		"kernel_version_check", "no_atomic_move", "assign_uuid",
		"no_start_watchdog", "overlaybd_mount", "no_kernel_permission",
		"auto_fallback_nfs", "accesspoint", "access_key_id",
		"access_key_secret", "security_token", "ram", "ram_config_file",
		"tls_ciphers", "no_add_cgroup", "efc", BindTag, "numa_node",
	}

	UnsupportedOptions = []string{
		"cafile", "capath",
	}

	SkipNoLibwrapReleases = []string{
		RHEL8ReleaseName,
		CentOS8ReleaseName,
		AlibabaCloud3Release,
		AlibabaCloud3Lifsea,
	}

	SkipNoLibwrapReleaseIDs = map[string]map[string]bool{
		"alinux": {"3": true, "4": true},
	}

	CanonicalHeadersDict = map[string]string{"host": "%s"}
)

func init() {
	if len(CanonicalHeadersDict) == 0 {
		panic("CanonicalHeadersDict must not be empty")
	}
}

func CanonicalHeaders() string {
	keys := make([]string, 0, len(CanonicalHeadersDict))
	for k := range CanonicalHeadersDict {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[i] > keys[j] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+":"+CanonicalHeadersDict[k])
	}
	var s string
	for i, l := range lines {
		if i > 0 {
			s += "\n"
		}
		s += l
	}
	return s
}

func SignedHeaders() string {
	keys := make([]string, 0, len(CanonicalHeadersDict))
	for k := range CanonicalHeadersDict {
		keys = append(keys, k)
	}
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[i] > keys[j] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	var s string
	for i, k := range keys {
		if i > 0 {
			s += ";"
		}
		s += k
	}
	return s
}

func IsAlinasOnlyOption(k string) bool {
	for _, o := range AlinasOnlyOptions {
		if o == k {
			return true
		}
	}
	return false
}

func IsUnsupportedOption(k string) bool {
	for _, o := range UnsupportedOptions {
		if o == k {
			return true
		}
	}
	return false
}
