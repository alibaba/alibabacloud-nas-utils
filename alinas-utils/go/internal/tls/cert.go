package tls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"alinas-go/internal/auth"
	"alinas-go/internal/config"
	"alinas-go/internal/consts"
	"alinas-go/internal/stats"
	"alinas-go/internal/sys"
)

type TLSPaths struct {
	MountDir    string
	DatabaseDir string
	CertsDir    string
	Index       string
	IndexAttr   string
	Serial      string
	Rand        string
}

func TLSPathsDictionary(mountName, basePath string) TLSPaths {
	if basePath == "" {
		basePath = consts.StateFileDir
	}
	mountDir := filepath.Join(basePath, mountName)
	return TLSPaths{
		MountDir:    mountDir,
		DatabaseDir: filepath.Join(mountDir, "database"),
		CertsDir:    filepath.Join(mountDir, "certs"),
		Index:       filepath.Join(mountDir, "database", "index.txt"),
		IndexAttr:   filepath.Join(mountDir, "database", "index.txt.attr"),
		Serial:      filepath.Join(mountDir, "database", "serial"),
		Rand:        filepath.Join(mountDir, "database", ".rand"),
	}
}

func GetPrivateKeyPath() string {
	return consts.PrivateKeyFile
}

func CheckAndRemoveLockFile(path string, f *os.File) {
	if f != nil {
		_ = f.Close()
	}
	if err := os.Remove(path); err != nil {
		if !os.IsNotExist(err) {
			config.Log().Errorf("Could not remove %s. Unexpected exception: %v", path, err)
		} else {
			config.Log().Debugf("%s does not exist, the file is already removed", path)
		}
		return
	}
	config.Log().Debugf("Removed %s successfully", path)
}

// ---------------------------------------------------------------------------
// Private key management (Go-native, no openssl fork)
// ---------------------------------------------------------------------------

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM format in %s", path)
	}
	// Support both PKCS#8 ("PRIVATE KEY", produced by openssl genpkey)
	// and PKCS#1 ("RSA PRIVATE KEY", produced by openssl genrsa).
	if block.Type == "RSA PRIVATE KEY" {
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an RSA private key", path)
	}
	return rsaKey, nil
}

func generateAndSavePrivateKey(path string) (*rsa.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, err
	}
	// Use PKCS#8 to match the output format of "openssl genpkey".
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemData := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, pemData, 0o400); err != nil {
		return nil, err
	}
	return key, nil
}

func CheckAndCreatePrivateKey(basePath string) string {
	stats.Record("check_create_private_key_start")
	defer stats.Record("check_create_private_key_end")

	if basePath == "" {
		basePath = consts.StateFileDir
	}
	key := GetPrivateKeyPath()

	for {
		lockPath := filepath.Join(basePath, "private-key-lock")
		f, err := os.OpenFile(lockPath, os.O_CREATE|syscall.O_DSYNC|os.O_EXCL|os.O_RDWR, 0o644)
		if err != nil {
			if os.IsExist(err) {
				config.Log().Infof("Failed to take out private key creation lock, sleeping %v", consts.DefaultTimeout)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			if os.IsNotExist(err) {
				config.Log().Debugf("lock file does not exist or Bad file descriptor, file already removed")
				continue
			}
			sys.Fatal(fmt.Sprintf("Could not create lock file %s: %v", lockPath, err))
		}
		_, _ = f.WriteString(fmt.Sprintf("PID: %d", os.Getpid()))
		if _, err := os.Stat(key); os.IsNotExist(err) {
			if _, err := generateAndSavePrivateKey(key); err != nil {
				CheckAndRemoveLockFile(lockPath, f)
				sys.Fatal(fmt.Sprintf("Failed to generate private key %s: %v", key, err))
			}
		}
		CheckAndRemoveLockFile(lockPath, f)
		return key
	}
}

// ---------------------------------------------------------------------------
// Public key SHA-1 (in-process, replaces openssl rsa -pubout + asn1parse)
// ---------------------------------------------------------------------------

const (
	tagSequence  = 0x30
	tagBitString = 0x03
)

// derContent returns the value bytes of the DER TLV at the start of der, plus
// the bytes following the TLV. It handles both short- and long-form lengths.
func derContent(der []byte) (content, rest []byte, ok bool) {
	if len(der) < 2 {
		return nil, nil, false
	}
	length := int(der[1])
	offset := 2
	if length&0x80 != 0 {
		n := length & 0x7f
		if n == 0 || offset+n > len(der) {
			return nil, nil, false
		}
		length = 0
		for i := 0; i < n; i++ {
			length = length<<8 | int(der[offset+i])
		}
		offset += n
	}
	if offset+length > len(der) {
		return nil, nil, false
	}
	return der[offset : offset+length], der[offset+length:], true
}

// GetPublicKeySHA1 returns the SHA-1 of the SubjectPublicKey BIT STRING
// content (i.e. the DER-encoded RSAPublicKey) of a PKIX public key file.
func GetPublicKeySHA1(publicKey string) string {
	b, err := os.ReadFile(publicKey)
	if err != nil {
		sys.Fatal(fmt.Sprintf("Unable to read public key file %s: %v", publicKey, err))
	}
	block, _ := pem.Decode(b)
	if block == nil {
		sys.Fatal(fmt.Sprintf("Unable to decode public key file %s: invalid PEM format", publicKey))
	}

	der := block.Bytes
	if len(der) < 2 || der[0] != tagSequence {
		sys.Fatal(fmt.Sprintf("Public key file, %s, is incorrectly formatted", publicKey))
	}
	spkiContent, _, ok := derContent(der)
	if !ok {
		sys.Fatal(fmt.Sprintf("Public key file, %s, is incorrectly formatted", publicKey))
	}
	if len(spkiContent) < 2 || spkiContent[0] != tagSequence {
		sys.Fatal(fmt.Sprintf("Public key file, %s, is incorrectly formatted", publicKey))
	}
	_, rest, ok := derContent(spkiContent)
	if !ok || len(rest) == 0 || rest[0] != tagBitString {
		sys.Fatal(fmt.Sprintf("Public key file, %s, is incorrectly formatted", publicKey))
	}
	bitStringContent, _, ok := derContent(rest)
	if !ok || len(bitStringContent) < 1 {
		sys.Fatal(fmt.Sprintf("Public key file, %s, is incorrectly formatted", publicKey))
	}
	key := bitStringContent[1:]
	sum := sha1.Sum(key)
	return hex.EncodeToString(sum[:])
}

// computePublicKeySHA1 computes the same value as GetPublicKeySHA1 but from an
// in-memory RSA public key, avoiding any file I/O.
func computePublicKeySHA1(pub *rsa.PublicKey) string {
	der := x509.MarshalPKCS1PublicKey(pub)
	sum := sha1.Sum(der)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Directory helpers
// ---------------------------------------------------------------------------

func createRequiredDirectory(cfg *config.SafeConfig, directory string) {
	modeStr := cfg.Get(consts.ConfigSection, "state_file_dir_mode", "750")
	mode, err := strconv.ParseInt(modeStr, 8, 32)
	if err != nil {
		config.Log().Warningf("Bad state_file_dir_mode %q in config file %s", modeStr, consts.ConfigFile)
		mode = 0o750
	}
	if err := os.MkdirAll(directory, os.FileMode(mode)); err != nil {
		sys.Fatal(fmt.Sprintf("Failed to create directory %s: %v", directory, err))
	}
}

// ---------------------------------------------------------------------------
// ASN.1 helpers for custom certificate extensions
// ---------------------------------------------------------------------------

var (
	oidAccessPoint = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 1}
	oidClientAuth  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 2}
	oidFSID        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 3}
	oidClientInfo  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 4}
)

func marshalUTF8String(s string) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal,
		Tag:   asn1.TagUTF8String,
		Bytes: []byte(s),
	})
}

func marshalOctetString(b []byte) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal,
		Tag:   asn1.TagOctetString,
		Bytes: b,
	})
}

func marshalUTCTime(t time.Time) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal,
		Tag:   asn1.TagUTCTime,
		Bytes: []byte(t.UTC().Format(consts.CertDatetimeFormat)),
	})
}

func marshalExplicit(tag int, inner []byte) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        tag,
		IsCompound: true,
		Bytes:      inner,
	})
}

func marshalSequence(elements ...[]byte) ([]byte, error) {
	var content []byte
	for _, e := range elements {
		content = append(content, e...)
	}
	return asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      content,
	})
}

// buildClientAuthExtension builds the DER for the alinas_client_auth SEQUENCE:
//
//	SEQUENCE {
//	    UTF8String accessKeyId
//	    OCTET STRING signature        (ASCII bytes of hex signature)
//	    UTCTime   sigv4DateTime
//	    [0] EXPLICIT UTF8String sessionToken  (optional, omitted when empty)
//	}
func buildClientAuthExtension(accessKeyID string, signature []byte, date time.Time, sessionToken string) ([]byte, error) {
	akID, err := marshalUTF8String(accessKeyID)
	if err != nil {
		return nil, err
	}
	sig, err := marshalOctetString(signature)
	if err != nil {
		return nil, err
	}
	dt, err := marshalUTCTime(date)
	if err != nil {
		return nil, err
	}

	elements := [][]byte{akID, sig, dt}
	if sessionToken != "" {
		tokenInner, err := marshalUTF8String(sessionToken)
		if err != nil {
			return nil, err
		}
		tokenExplicit, err := marshalExplicit(0, tokenInner)
		if err != nil {
			return nil, err
		}
		elements = append(elements, tokenExplicit)
	}
	return marshalSequence(elements...)
}

// buildClientInfoExtension builds the DER for the alinas_client_info SEQUENCE:
//
//	SEQUENCE {
//	    UTF8String val1    (sorted by key)
//	    UTF8String val2
//	    ...
//	    [0] EXPLICIT UTF8String region
//	}
func buildClientInfoExtension(clientInfo map[string]string, region string) ([]byte, error) {
	keys := make([]string, 0, len(clientInfo))
	for k := range clientInfo {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var elements [][]byte
	for _, k := range keys {
		val, err := marshalUTF8String(clientInfo[k])
		if err != nil {
			return nil, err
		}
		elements = append(elements, val)
	}
	if region != "" {
		regInner, err := marshalUTF8String(region)
		if err != nil {
			return nil, err
		}
		regExplicit, err := marshalExplicit(0, regInner)
		if err != nil {
			return nil, err
		}
		elements = append(elements, regExplicit)
	}
	return marshalSequence(elements...)
}

// ---------------------------------------------------------------------------
// Time helpers (moved from openssl.go)
// ---------------------------------------------------------------------------

func GetUTCNow() time.Time {
	return time.Now().UTC()
}

func GetCertificateTimestamp(currentTime time.Time, d time.Duration) string {
	return currentTime.Add(d).Format(consts.CertDatetimeFormat)
}

// ---------------------------------------------------------------------------
// Certificate creation (Go-native, replaces 4 openssl forks)
// ---------------------------------------------------------------------------

func CreateCertificate(
	cfg *config.SafeConfig,
	mountName, commonName, region, fsID string,
	creds *auth.Credentials,
	apID string,
	clientInfo map[string]string,
	basePath string,
) string {
	stats.Record("create_certificate_start")
	defer stats.Record("create_certificate_end")

	currentTime := GetUTCNow()
	tlsPaths := TLSPathsDictionary(mountName, basePath)

	createRequiredDirectory(cfg, tlsPaths.MountDir)
	createRequiredDirectory(cfg, tlsPaths.CertsDir)

	privateKeyPath := CheckAndCreatePrivateKey(basePath)
	rsaKey, err := loadPrivateKey(privateKeyPath)
	if err != nil {
		sys.Fatal(fmt.Sprintf("Failed to load private key %s: %v", privateKeyPath, err))
	}

	// Build custom extensions (matches the old openssl v3_ca extensions).
	var extensions []pkix.Extension

	if apID != "" {
		val, err := marshalUTF8String(apID)
		if err != nil {
			sys.Fatal(fmt.Sprintf("Failed to marshal accessPoint extension: %v", err))
		}
		extensions = append(extensions, pkix.Extension{Id: oidAccessPoint, Value: val})
	}

	if creds != nil {
		publicKeyHash := computePublicKeySHA1(&rsaKey.PublicKey)
		canonicalRequest := auth.CreateCanonicalRequest(publicKeyHash, currentTime, creds.AccessKeyID, region, fsID, creds.SecurityToken)
		stringToSign := auth.CreateStringToSign(canonicalRequest, currentTime, region)
		signature := auth.CalculateSignature(stringToSign, currentTime, creds.AccessKeySecret, region)

		authVal, err := buildClientAuthExtension(
			creds.AccessKeyID,
			[]byte(signature),
			currentTime,
			creds.SecurityToken,
		)
		if err != nil {
			sys.Fatal(fmt.Sprintf("Failed to build client auth extension: %v", err))
		}
		extensions = append(extensions, pkix.Extension{Id: oidClientAuth, Value: authVal})
	}

	fsidVal, err := marshalUTF8String(fsID)
	if err != nil {
		sys.Fatal(fmt.Sprintf("Failed to marshal fsID extension: %v", err))
	}
	extensions = append(extensions, pkix.Extension{Id: oidFSID, Value: fsidVal})

	if clientInfo != nil {
		infoVal, err := buildClientInfoExtension(clientInfo, region)
		if err != nil {
			sys.Fatal(fmt.Sprintf("Failed to build client info extension: %v", err))
		}
		extensions = append(extensions, pkix.Extension{Id: oidClientInfo, Value: infoVal})
	}

	notBefore := currentTime.Add(-consts.NotBeforeMins * time.Minute)
	notAfter := currentTime.Add(consts.NotAfterHours * time.Hour)

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		sys.Fatal(fmt.Sprintf("Failed to generate serial number: %v", err))
	}

	// SubjectKeyId = SHA-1 of RSAPublicKey DER (same as openssl's
	// "subjectKeyIdentifier = hash").
	pubKeyDER := x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)
	ski := sha1.Sum(pubKeyDER)

	template := x509.Certificate{
		SerialNumber:    serialNumber,
		Subject:         pkix.Name{CommonName: commonName},
		NotBefore:       notBefore,
		NotAfter:        notAfter,
		SubjectKeyId:    ski[:],
		ExtraExtensions: extensions,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		sys.Fatal(fmt.Sprintf("Failed to create self-signed certificate: %v", err))
	}

	certificate := filepath.Join(tlsPaths.MountDir, "certificate.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile(certificate, certPEM, 0o644); err != nil {
		sys.Fatal(fmt.Sprintf("Failed to write certificate %s: %v", certificate, err))
	}

	return currentTime.Format(consts.CertDatetimeFormat)
}

// ---------------------------------------------------------------------------
// BootstrapTLS (unchanged signature, calls the rewritten CreateCertificate)
// ---------------------------------------------------------------------------

func BootstrapTLS(
	cfg *config.SafeConfig,
	fsID, mountpoint, localDNS, dnsName string,
	creds *auth.Credentials,
	options map[string]string,
	stateFileDir string,
) (string, *exec.Cmd, []string, *CertDetails) {
	if stateFileDir == "" {
		stateFileDir = consts.StateFileDir
	}
	host := options["proxy"]
	portStr := options["proxy_port"]
	port := 0
	_, _ = fmt.Sscanf(portStr, "%d", &port)
	remote := options["nas_ip"]

	verifyLevel := consts.DefaultStunnelVerifyLevel
	if v, ok := options["verify"]; ok {
		_, _ = fmt.Sscanf(v, "%d", &verifyLevel)
	}
	options["verify"] = fmt.Sprintf("%d", verifyLevel)

	certDetails := &CertDetails{}
	apID := options["accesspoint"]
	if apID != "" {
		certDetails.AccessPoint = apID
	}

	tlsCiphers := options["tls_ciphers"]
	if tlsCiphers == "" {
		tlsCiphers = consts.DefaultStunnelTLSCiphers
	} else if tlsCiphers == "original" {
		tlsCiphers = ""
	}

	clientInfo := auth.GetClientInfo(cfg)
	region := auth.GetTargetRegion(cfg, fsID)

	certDetails.MountStateDir = localDNS + "+"
	hostname, _ := os.Hostname()
	if len(hostname) > 64 {
		hostname = hostname[:64]
	}
	certDetails.CommonName = hostname
	certDetails.Region = region
	certDetails.CertificateCreationTime = CreateCertificate(
		cfg,
		certDetails.MountStateDir,
		certDetails.CommonName,
		certDetails.Region,
		fsID,
		creds,
		apID,
		clientInfo,
		stateFileDir,
	)
	certDetails.Certificate = filepath.Join(stateFileDir, certDetails.MountStateDir, "certificate.pem")
	certDetails.PrivateKey = GetPrivateKeyPath()
	certDetails.FSID = fsID
	if creds != nil && creds.Source != "" {
		certDetails.CredentialsMethod = creds.Source
	}

	stunnelConfigFile := WriteStunnelConfigFile(cfg, stateFileDir, localDNS, host, port, remote, verifyLevel, "", certDetails, tlsCiphers)
	tunnelArgs := []string{"stunnel", stunnelConfigFile}
	config.Log().Infof("Starting TLS tunnel: %q", strings.Join(tunnelArgs, " "))
	stats.Record("stunnel_start")
	tunnelProc := exec.Command(tunnelArgs[0], tunnelArgs[1:]...)
	tunnelProc.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := tunnelProc.Start(); err != nil {
		sys.Fatal(fmt.Sprintf("Failed to start stunnel: %v", err))
	}
	stats.Record("stunnel_process_started")
	config.Log().Infof("Started TLS tunnel, pid: %d", tunnelProc.Process.Pid)
	return stunnelConfigFile, tunnelProc, tunnelArgs, certDetails
}
