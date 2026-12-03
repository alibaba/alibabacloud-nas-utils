package tls

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMarshalUTF8String(t *testing.T) {
	der, err := marshalUTF8String("hello")
	if err != nil {
		t.Fatalf("marshalUTF8String failed: %v", err)
	}
	if len(der) < 7 || der[0] != 0x0c {
		t.Fatalf("expected UTF8String tag 0x0c, got %x", der)
	}
	var s string
	if _, err := asn1.Unmarshal(der, &s); err != nil {
		t.Fatalf("asn1.Unmarshal string failed: %v", err)
	}
	if s != "hello" {
		t.Fatalf("expected 'hello', got %q", s)
	}
}

func TestMarshalOctetString(t *testing.T) {
	der, err := marshalOctetString([]byte("a1b2c3"))
	if err != nil {
		t.Fatalf("marshalOctetString failed: %v", err)
	}
	if der[0] != 0x04 {
		t.Fatalf("expected OCTET STRING tag 0x04, got %x", der)
	}
	var b []byte
	if _, err := asn1.Unmarshal(der, &b); err != nil {
		t.Fatalf("asn1.Unmarshal []byte failed: %v", err)
	}
	if string(b) != "a1b2c3" {
		t.Fatalf("expected 'a1b2c3', got %q", string(b))
	}
}

func TestMarshalUTCTime(t *testing.T) {
	date := time.Date(2026, 7, 22, 15, 19, 45, 0, time.UTC)
	der, err := marshalUTCTime(date)
	if err != nil {
		t.Fatalf("marshalUTCTime failed: %v", err)
	}
	if der[0] != 0x17 {
		t.Fatalf("expected UTCTime tag 0x17, got %x", der)
	}
	var parsed time.Time
	if _, err := asn1.Unmarshal(der, &parsed); err != nil {
		t.Fatalf("asn1.Unmarshal time failed: %v", err)
	}
	if !parsed.Equal(date) {
		t.Fatalf("expected %v, got %v", date, parsed)
	}
}

func TestMarshalExplicit(t *testing.T) {
	inner, _ := marshalUTF8String("token123")
	der, err := marshalExplicit(0, inner)
	if err != nil {
		t.Fatalf("marshalExplicit failed: %v", err)
	}
	if der[0] != 0xa0 {
		t.Fatalf("expected context-specific [0] constructed tag 0xa0, got %x", der)
	}
}

func TestMarshalSequence(t *testing.T) {
	a, _ := marshalUTF8String("a")
	b, _ := marshalUTF8String("b")
	der, err := marshalSequence(a, b)
	if err != nil {
		t.Fatalf("marshalSequence failed: %v", err)
	}
	if der[0] != 0x30 {
		t.Fatalf("expected SEQUENCE tag 0x30, got %x", der)
	}
}

func TestBuildClientAuthExtension(t *testing.T) {
	date := time.Date(2026, 7, 22, 15, 19, 45, 0, time.UTC)
	der, err := buildClientAuthExtension("AKID123", []byte("deadbeef"), date, "sessiontoken")
	if err != nil {
		t.Fatalf("buildClientAuthExtension failed: %v", err)
	}

	type clientAuth struct {
		AccessKeyID   string    `asn1:"utf8"`
		Signature     []byte
		SigV4DateTime time.Time `asn1:"utctime"`
		SessionToken  string    `asn1:"explicit,tag:0,utf8,optional"`
	}
	var v clientAuth
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		t.Fatalf("failed to unmarshal client auth: %v", err)
	}
	if v.AccessKeyID != "AKID123" {
		t.Errorf("AccessKeyID = %q, want %q", v.AccessKeyID, "AKID123")
	}
	if string(v.Signature) != "deadbeef" {
		t.Errorf("Signature = %q, want %q", string(v.Signature), "deadbeef")
	}
	if !v.SigV4DateTime.Equal(date) {
		t.Errorf("SigV4DateTime = %v, want %v", v.SigV4DateTime, date)
	}
	if v.SessionToken != "sessiontoken" {
		t.Errorf("SessionToken = %q, want %q", v.SessionToken, "sessiontoken")
	}
}

func TestBuildClientAuthExtensionNoToken(t *testing.T) {
	date := time.Date(2026, 7, 22, 15, 19, 45, 0, time.UTC)
	der, err := buildClientAuthExtension("AKID123", []byte("deadbeef"), date, "")
	if err != nil {
		t.Fatalf("buildClientAuthExtension failed: %v", err)
	}

	type clientAuth struct {
		AccessKeyID   string    `asn1:"utf8"`
		Signature     []byte
		SigV4DateTime time.Time `asn1:"utctime"`
		SessionToken  string    `asn1:"explicit,tag:0,utf8,optional"`
	}
	var v clientAuth
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		t.Fatalf("failed to unmarshal client auth: %v", err)
	}
	if v.SessionToken != "" {
		t.Errorf("SessionToken should be empty, got %q", v.SessionToken)
	}
}

func TestBuildClientInfoExtension(t *testing.T) {
	info := map[string]string{
		"alinas_utils_version": "alinas-utils-1.0",
		"source":               "test",
	}
	der, err := buildClientInfoExtension(info, "cn-hangzhou")
	if err != nil {
		t.Fatalf("buildClientInfoExtension failed: %v", err)
	}

	type clientInfo struct {
		AlinasUtilsVersion string `asn1:"utf8"`
		Source             string `asn1:"utf8"`
		Region             string `asn1:"explicit,tag:0,utf8,optional"`
	}
	var v clientInfo
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		t.Fatalf("failed to unmarshal client info: %v", err)
	}
	if v.AlinasUtilsVersion != "alinas-utils-1.0" {
		t.Errorf("AlinasUtilsVersion = %q, want %q", v.AlinasUtilsVersion, "alinas-utils-1.0")
	}
	if v.Source != "test" {
		t.Errorf("Source = %q, want %q", v.Source, "test")
	}
	if v.Region != "cn-hangzhou" {
		t.Errorf("Region = %q, want %q", v.Region, "cn-hangzhou")
	}
}

func TestComputePublicKeySHA1(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	hash := computePublicKeySHA1(&key.PublicKey)
	if len(hash) != 40 {
		t.Fatalf("SHA-1 hex should be 40 chars, got %d", len(hash))
	}

	// Verify it matches GetPublicKeySHA1 when the same key is written to a
	// PEM file in PKIX format (same format openssl rsa -pubout produces).
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	tmpDir := t.TempDir()
	pubFile := filepath.Join(tmpDir, "pubkey.pem")
	_ = os.WriteFile(pubFile, pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	}), 0o644)
	hash2 := GetPublicKeySHA1(pubFile)
	if hash != hash2 {
		t.Errorf("computePublicKeySHA1=%q != GetPublicKeySHA1=%q", hash, hash2)
	}
}

func TestCreateSelfSignedCertWithExtensions(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	date := time.Now().UTC()
	apID := "ap-12345"
	fsID := "alinas-testfs"
	region := "cn-hangzhou"
	clientInfo := map[string]string{
		"alinas_utils_version": "alinas-utils-test",
		"source":               "unittest",
	}

	apVal, _ := marshalUTF8String(apID)
	authVal, _ := buildClientAuthExtension("AKID123", []byte("sig"), date, "tok")
	fsidVal, _ := marshalUTF8String(fsID)
	infoVal, _ := buildClientInfoExtension(clientInfo, region)

	ski := sha1.Sum(x509.MarshalPKCS1PublicKey(&key.PublicKey))

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-host"},
		NotBefore:    date.Add(-15 * time.Minute),
		NotAfter:     date.Add(3 * time.Hour),
		SubjectKeyId: ski[:],
		ExtraExtensions: []pkix.Extension{
			{Id: oidAccessPoint, Value: apVal},
			{Id: oidClientAuth, Value: authVal},
			{Id: oidFSID, Value: fsidVal},
			{Id: oidClientInfo, Value: infoVal},
		},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}

	if cert.Subject.CommonName != "test-host" {
		t.Errorf("CN = %q, want %q", cert.Subject.CommonName, "test-host")
	}

	found := map[string]bool{}
	for _, ext := range cert.Extensions {
		found[ext.Id.String()] = true
	}
	for _, oid := range []string{
		oidAccessPoint.String(),
		oidClientAuth.String(),
		oidFSID.String(),
		oidClientInfo.String(),
	} {
		if !found[oid] {
			t.Errorf("extension %s not found in certificate", oid)
		}
	}

	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidFSID) {
			var s string
			if _, err := asn1.Unmarshal(ext.Value, &s); err != nil {
				t.Fatalf("unmarshal fsID extension: %v", err)
			}
			if s != fsID {
				t.Errorf("fsID extension value = %q, want %q", s, fsID)
			}
		}
		if ext.Id.Equal(oidAccessPoint) {
			var s string
			if _, err := asn1.Unmarshal(ext.Value, &s); err != nil {
				t.Fatalf("unmarshal apID extension: %v", err)
			}
			if s != apID {
				t.Errorf("apID extension value = %q, want %q", s, apID)
			}
		}
	}
}

func TestGenerateAndSavePrivateKey(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "test-key.pem")

	key, err := generateAndSavePrivateKey(keyPath)
	if err != nil {
		t.Fatalf("generateAndSavePrivateKey: %v", err)
	}
	if key == nil {
		t.Fatal("key should not be nil")
	}
	if key.N.BitLen() != 3072 {
		t.Errorf("key size = %d, want 3072", key.N.BitLen())
	}

	// Verify PEM type is PKCS#8 ("PRIVATE KEY"), matching openssl genpkey.
	b, _ := os.ReadFile(keyPath)
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Errorf("PEM type = %q, want %q", block.Type, "PRIVATE KEY")
	}

	// Verify the file exists and can be loaded.
	loaded, err := loadPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("loadPrivateKey: %v", err)
	}
	if loaded.N.Cmp(key.N) != 0 {
		t.Error("loaded key modulus does not match")
	}
}

func TestLoadPrivateKeyPKCS1(t *testing.T) {
	// Verify loadPrivateKey also accepts PKCS#1 format ("RSA PRIVATE KEY").
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "key.pem")
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	if err := os.WriteFile(keyPath, pemData, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	loaded, err := loadPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("loadPrivateKey (PKCS#1): %v", err)
	}
	if loaded.N.Cmp(key.N) != 0 {
		t.Error("PKCS#1 key modulus mismatch")
	}
}
