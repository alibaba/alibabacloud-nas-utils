package mount

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"alinas-go/internal/consts"
	"alinas-go/internal/sys"
)

type Options map[string]string

func ParseOptions(s string) Options {
	opts := Options{}
	for _, o := range strings.Split(s, ",") {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		if idx := strings.IndexByte(o, '='); idx >= 0 {
			opts[o[:idx]] = o[idx+1:]
		} else {
			opts[o] = ""
		}
	}
	return opts
}

func (o Options) Has(k string) bool {
	_, ok := o[k]
	return ok
}

func (o Options) Get(k, def string) string {
	if v, ok := o[k]; ok {
		return v
	}
	return def
}

func (o Options) Copy() Options {
	out := make(Options, len(o))
	for k, v := range o {
		out[k] = v
	}
	return out
}

func ValidateOptions(options Options) {
	if options.Has("efc") {
		return
	}
	if options.Has("tls") {
		if options.Has("direct") {
			sys.Fatal("Option tls conflicts with direct")
		}
	}
	if options.Has("alitimeo") {
		_ = GetAlitimeout(options)
	}
}

func SerializeOptions(options Options) string {
	keys := make([]string, 0, len(options))
	for k := range options {
		if consts.IsAlinasOnlyOption(k) {
			continue
		}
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
		v := options[k]
		if v == "" {
			parts = append(parts, k)
		} else {
			parts = append(parts, fmt.Sprintf("%s=%s", k, v))
		}
	}
	return strings.Join(parts, ",")
}

func maskValueForLog(value string, keep int) string {
	if value == "" {
		return ""
	}
	if keep <= 0 {
		return "***"
	}
	if len(value) <= keep {
		return value + "***"
	}
	return value[:keep] + "***"
}

func SanitizeOptionsForLog(options Options) Options {
	sensitive := map[string]int{
		"access_key_id":     10,
		"access_key_secret": 0,
		"security_token":    0,
	}
	out := make(Options, len(options))
	for k, v := range options {
		if keep, ok := sensitive[k]; ok {
			out[k] = maskValueForLog(v, keep)
		} else {
			out[k] = v
		}
	}
	return out
}

func GetAlitimeout(options Options) int {
	v := options.Get("alitimeo", strconv.Itoa(consts.DefaultAlitimeout))
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		sys.Fatal(fmt.Sprintf("Bad alitimeo: should be a positive integer: alitimeo=%s", v))
	}
	return n
}

func fixNFSVersCompatibility(options Options) {
	vers := options["vers"]
	if vers != "3" && vers != "4.0" {
		sys.Fatal("Internal error: vers should be 3 or 4.0")
	}
	if vers != "3" {
		options["vers"] = "4"
		options["minorversion"] = "0"
	}
}

func GetNFSMountOptions(options Options) Options {
	if v, ok := options["nfsvers"]; ok {
		options["vers"] = v
		delete(options, "nfsvers")
	}
	if _, ok := options["vers"]; !ok {
		options["vers"] = "3"
	}
	if _, ok := options["rsize"]; !ok {
		options["rsize"] = "1048576"
	}
	if _, ok := options["wsize"]; !ok {
		options["wsize"] = "1048576"
	}
	_, hasSoft := options["soft"]
	_, hasHard := options["hard"]
	if !hasSoft && !hasHard {
		options["hard"] = ""
	}
	if _, ok := options["timeo"]; !ok {
		options["timeo"] = "600"
	}
	if _, ok := options["retrans"]; !ok {
		options["retrans"] = "2"
	}
	if _, ok := options["noresvport"]; !ok {
		options["noresvport"] = ""
	}

	options["vers"] = fmt.Sprintf("%v", options["vers"])

	if _, ok := options["tls"]; ok {
		if _, ok := options["proxy"]; !ok {
			sys.Fatal(`Internal error: "tls" without "proxy"`)
		}
	}
	if _, ok := options["accesspoint"]; ok {
		if _, ok := options["tls"]; !ok {
			sys.Fatal(`Internal error: "accesspoint" without "tls"`)
		}
	}
	if _, ok := options["proxy"]; ok {
		if _, ok := options["proxy_port"]; !ok {
			sys.Fatal(`Internal error: "proxy" without "proxy_port"`)
		}
		if _, ok := options["port"]; ok {
			sys.Fatal(`The "port" should only be used with "direct"`)
		}
		options["port"] = options["proxy_port"]
	}

	if options["vers"] == "3" {
		port := options.Get("proxy_port", "2049")
		options["port"] = port
		options["mountport"] = port
		options["nolock"] = ""
		options["proto"] = "tcp"
	}

	fixNFSVersCompatibility(options)
	return options
}

func GetMountCmd(options Options) string {
	v, ok := options["vers"]
	if !ok {
		sys.Fatal("Option vers is not specified: use vers=3 or vers=4.0")
	}
	switch v {
	case "3":
		return "/sbin/mount.nfs"
	case "4":
		return "/sbin/mount.nfs4"
	}
	sys.Fatal(fmt.Sprintf("Option vers %s is wrong: use vers=3 or vers=4.0", v))
	return ""
}

func CheckUnsupportedOptions(options Options) {
	for _, name := range consts.UnsupportedOptions {
		if _, ok := options[name]; !ok {
			continue
		}
		warn := fmt.Sprintf(`The "%s" option is not supported and has been ignored, as aliyun-alinas-utils relies on a built-in trust store.`, name)
		fmt.Fprintf(os.Stderr, "WARN: %s\n", warn)
		delete(options, name)
	}
}

var (
	fsIDPattern = regexp.MustCompile(`^(?P<fs_id>[-0-9a-z.]+)(?::(?P<path>/.*))?$`)
	mpURLPattern = regexp.MustCompile(`^(?P<url>[-0-9a-z.]+)(?::(?P<path>/.*))?$`)
)
