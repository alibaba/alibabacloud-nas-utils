package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/sys"
)

type Credentials struct {
	AccessKeyID     string
	AccessKeySecret string
	SecurityToken   string
	Source          string
}

func GetAlinasSecurityCredentials(options map[string]string) *Credentials {
	if _, ok := options["ram"]; !ok {
		return nil
	}
	c := &Credentials{}
	var ramConfigFile string
	if cfgFile, ok := options["ram_config_file"]; ok {
		abs, err := filepath.Abs(cfgFile)
		if err != nil {
			abs = cfgFile
		}
		ramConfigFile = abs
		c.Source = "selfconfig:" + abs
	} else {
		ramConfigFile = consts.DefaultRAMConfigFile
		c.Source = "default"
	}

	if cfg, err := readRAMConfig(ramConfigFile); err == nil && cfg != nil {
		c.AccessKeyID = cfg.AccessKeyID
		c.AccessKeySecret = cfg.AccessKeySecret
		c.SecurityToken = cfg.SecurityToken
	}

	if v, ok := options["access_key_id"]; ok {
		c.AccessKeyID = v
	}
	if v, ok := options["access_key_secret"]; ok {
		c.AccessKeySecret = v
	}
	if v, ok := options["security_token"]; ok {
		c.SecurityToken = v
	}

	if c.AccessKeyID == "" || c.AccessKeySecret == "" {
		sys.Fatal("access_key_id or access_key_secret not found")
	}
	return c
}

type ramConfig struct {
	AccessKeyID     string
	AccessKeySecret string
	SecurityToken   string
}

func readRAMConfig(path string) (*ramConfig, error) {
	cfg, err := config.ReadConfig(path)
	if err != nil {
		return nil, err
	}
	rc := &ramConfig{
		AccessKeyID:     cfg.Get(consts.RAMConfigSection, "accessKeyID", ""),
		AccessKeySecret: cfg.Get(consts.RAMConfigSection, "accessKeySecret", ""),
		SecurityToken:   cfg.Get(consts.RAMConfigSection, "securityToken", ""),
	}
	return rc, nil
}

func GetTargetRegion(cfg *config.SafeConfig, fsID string) string {
	if cfg.HasOption(consts.ConfigSection, "region") {
		return cfg.Get(consts.ConfigSection, "region", "")
	}
	parts := strings.Split(fsID, ".")
	return parts[len(parts)-1]
}

func GetClientInfo(cfg *config.SafeConfig) map[string]string {
	info := map[string]string{}
	if cfg.HasOption(consts.ClientInfoSection, "source") {
		src := cfg.Get(consts.ClientInfoSection, "source", "")
		if len(src) > 0 && len(src) <= consts.ClientSourceStrLenLimit {
			info["source"] = src
		}
	}
	if _, ok := info["source"]; !ok {
		info["source"] = consts.DefaultUnknownValue
	}
	info["alinas_utils_version"] = fmt.Sprintf("%s-%s", consts.RPMName, sys.GetVersion())
	return info
}

func GetCredentialScope(t time.Time, region string) string {
	return strings.Join([]string{
		t.Format(consts.DateOnlyFormat),
		region,
		consts.Service,
		consts.Aliyun4Request,
	}, "/")
}

func createCanonicalQueryString(publicKeyHash, credential, formattedDateTime string, sessionToken string) string {
	type kv struct {
		k, v string
	}
	params := []kv{
		{"Action", "Connect"},
		{"PublicKeyHash", url.QueryEscape(publicKeyHash)},
		{"X-Alinas-Algorithm", consts.Algorithm},
		{"X-Alinas-Credential", credential},
		{"X-Alinas-Date", url.QueryEscape(formattedDateTime)},
		{"X-Alinas-Expires", "86400"},
		{"X-Alinas-SignedHeaders", consts.SignedHeaders()},
	}
	if sessionToken != "" {
		params = append(params, kv{"X-Alinas-Security-Token", url.QueryEscape(sessionToken)})
	}
	for i := 0; i < len(params); i++ {
		for j := i + 1; j < len(params); j++ {
			if params[i].k > params[j].k {
				params[i], params[j] = params[j], params[i]
			}
		}
	}
	parts := make([]string, 0, len(params))
	for _, p := range params {
		parts = append(parts, p.k+"="+p.v)
	}
	return strings.Join(parts, "&")
}

func CreateCanonicalRequest(publicKeyHash string, t time.Time, accessKey, region, fsID, sessionToken string) string {
	formattedDateTime := t.Format(consts.SigV4DateTimeFormat)
	credential := url.QueryEscape(accessKey + "/" + GetCredentialScope(t, region))
	canonicalQuery := createCanonicalQueryString(publicKeyHash, credential, formattedDateTime, sessionToken)

	canonicalHeaders := fmt.Sprintf("host:%s", fsID)

	request := consts.HTTPRequestMethod + "\n"
	request += consts.CanonicalURI + "\n"
	request += canonicalQuery + "\n"
	request += canonicalHeaders + "\n"
	request += consts.SignedHeaders() + "\n"

	sum := sha256.Sum256([]byte(""))
	request += hex.EncodeToString(sum[:])
	return request
}

func CreateStringToSign(canonicalRequest string, t time.Time, region string) string {
	sum := sha256.Sum256([]byte(canonicalRequest))
	parts := []string{
		consts.Algorithm,
		t.Format(consts.SigV4DateTimeFormat),
		GetCredentialScope(t, region),
		hex.EncodeToString(sum[:]),
	}
	return strings.Join(parts, "\n")
}

func sign(key []byte, msg string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(msg))
	return mac.Sum(nil)
}

func CalculateSignature(stringToSign string, t time.Time, secretAccessKey, region string) string {
	keyDate := sign([]byte("aliyun_v4"+secretAccessKey), t.Format(consts.DateOnlyFormat))
	addRegion := sign(keyDate, region)
	addService := sign(addRegion, "nas")
	signingKey := sign(addService, "aliyun_v4_request")
	final := sign(signingKey, stringToSign)
	return hex.EncodeToString(final)
}
