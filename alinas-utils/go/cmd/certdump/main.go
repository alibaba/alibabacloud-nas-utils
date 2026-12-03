// Command certdump generates a self-signed client certificate using the same
// Go-native code path as mount.alinas, then writes certificate.pem and
// privateKey.pem to the current directory.  Inspect with:
//
//	openssl x509 -text -noout -in certificate.pem
//	openssl asn1parse -in certificate.pem
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sort"
	"time"
)

var (
	oidAccessPoint = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 1}
	oidClientAuth  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 2}
	oidFSID        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 3}
	oidClientInfo  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 4843, 7, 4}
)

func marshalUTF8String(s string) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte(s),
	})
}

func marshalOctetString(b []byte) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: b,
	})
}

func marshalUTCTime(t time.Time) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagUTCTime,
		Bytes: []byte(t.UTC().Format("060102150405Z")),
	})
}

func marshalExplicit(tag int, inner []byte) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: inner,
	})
}

func marshalSequence(elements ...[]byte) ([]byte, error) {
	var content []byte
	for _, e := range elements {
		content = append(content, e...)
	}
	return asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: content,
	})
}

func main() {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rsa.GenerateKey: %v\n", err)
		os.Exit(1)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "MarshalPKCS8PrivateKey: %v\n", err)
		os.Exit(1)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile("privateKey.pem", keyPEM, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write privateKey.pem: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Wrote privateKey.pem")

	date := time.Now().UTC()
	apID := "ap-test123"
	fsID := "alinas-testfs"
	region := "cn-hangzhou"
	accessKeyID := "AKIDTEST123456"
	signature := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	sessionToken := "testsessiontoken"
	clientInfo := map[string]string{
		"alinas_utils_version": "alinas-utils-test",
		"source":               "certdump",
	}

	var extensions []pkix.Extension

	// 7.1 accessPoint
	if apID != "" {
		val, _ := marshalUTF8String(apID)
		extensions = append(extensions, pkix.Extension{Id: oidAccessPoint, Value: val})
	}

	// 7.2 clientAuth
	akID, _ := marshalUTF8String(accessKeyID)
	sig, _ := marshalOctetString([]byte(signature))
	dt, _ := marshalUTCTime(date)
	authElems := [][]byte{akID, sig, dt}
	if sessionToken != "" {
		tokenInner, _ := marshalUTF8String(sessionToken)
		tokenExplicit, _ := marshalExplicit(0, tokenInner)
		authElems = append(authElems, tokenExplicit)
	}
	authVal, _ := marshalSequence(authElems...)
	extensions = append(extensions, pkix.Extension{Id: oidClientAuth, Value: authVal})

	// 7.3 fsID
	fsidVal, _ := marshalUTF8String(fsID)
	extensions = append(extensions, pkix.Extension{Id: oidFSID, Value: fsidVal})

	// 7.4 clientInfo — sorted by key
	infoKeys := make([]string, 0, len(clientInfo))
	for k := range clientInfo {
		infoKeys = append(infoKeys, k)
	}
	sort.Strings(infoKeys)
	var infoElems [][]byte
	for _, k := range infoKeys {
		val, _ := marshalUTF8String(clientInfo[k])
		infoElems = append(infoElems, val)
	}
	regInner, _ := marshalUTF8String(region)
	regExplicit, _ := marshalExplicit(0, regInner)
	infoElems = append(infoElems, regExplicit)
	infoVal, _ := marshalSequence(infoElems...)
	extensions = append(extensions, pkix.Extension{Id: oidClientInfo, Value: infoVal})

	// SubjectKeyId = SHA-1 of RSAPublicKey DER
	pubKeyDER := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	ski := sha1.Sum(pubKeyDER)

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))

	template := x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: "test-host"},
		NotBefore:       date.Add(-15 * time.Minute),
		NotAfter:        date.Add(3 * time.Hour),
		SubjectKeyId:    ski[:],
		ExtraExtensions: extensions,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		fmt.Fprintf(os.Stderr, "x509.CreateCertificate: %v\n", err)
		os.Exit(1)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	if err := os.WriteFile("certificate.pem", certPEM, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write certificate.pem: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("Wrote certificate.pem")
	fmt.Println()
	fmt.Println("Inspect with:")
	fmt.Println("  openssl x509 -text -noout -in certificate.pem")
	fmt.Println("  openssl asn1parse -in certificate.pem")
}
