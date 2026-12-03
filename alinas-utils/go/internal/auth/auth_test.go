package auth

import (
	"testing"
	"time"
)

func TestSigV4CrossValidation(t *testing.T) {
	// Test vector generated from the Python implementation
	date := time.Date(2024, 1, 15, 10, 30, 45, 0, time.UTC)
	publicKeyHash := "abc123def456"
	accessKey := "AKID_TEST"
	region := "cn-qingdao"
	fsID := "alinas-testfs"
	secret := "SK_TEST_SECRET"
	sessionToken := ""

	canonical := CreateCanonicalRequest(publicKeyHash, date, accessKey, region, fsID, sessionToken)

	expectedCanonical := "GET\n/\nAction=Connect&PublicKeyHash=abc123def456&X-Alinas-Algorithm=ALIYUN4-HMAC-SHA256&X-Alinas-Credential=AKID_TEST%2F20240115%2Fcn-qingdao%2Faliyun-alinas%2Faliyun4_request&X-Alinas-Date=20240115T103045Z&X-Alinas-Expires=86400&X-Alinas-SignedHeaders=host\nhost:alinas-testfs\nhost\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if canonical != expectedCanonical {
		t.Errorf("Canonical request mismatch:\n got:  %q\n want: %q", canonical, expectedCanonical)
	}

	stringToSign := CreateStringToSign(canonical, date, region)
	expectedStringToSign := "ALIYUN4-HMAC-SHA256\n20240115T103045Z\n20240115/cn-qingdao/aliyun-alinas/aliyun4_request\n274ff3b1d89ca6e5a3afbfbc76a32991a8cb6f7037b4c47d2802882d898147a1"
	if stringToSign != expectedStringToSign {
		t.Errorf("String to sign mismatch:\n got:  %q\n want: %q", stringToSign, expectedStringToSign)
	}

	signature := CalculateSignature(stringToSign, date, secret, region)
	expectedSignature := "b7c85f3d5be94ee3c3b4e8a553e9c7f24bcc5b9b339fff0e4ecfff63c30ec977"
	if signature != expectedSignature {
		t.Errorf("Signature mismatch:\n got:  %s\n want: %s", signature, expectedSignature)
	}
}

func TestGetCredentialScope(t *testing.T) {
	date := time.Date(2024, 1, 15, 10, 30, 45, 0, time.UTC)
	scope := GetCredentialScope(date, "cn-qingdao")
	expected := "20240115/cn-qingdao/aliyun-alinas/aliyun4_request"
	if scope != expected {
		t.Errorf("GetCredentialScope = %q, want %q", scope, expected)
	}
}
