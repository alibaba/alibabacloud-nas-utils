package mount

import (
	"testing"
)

func TestParseOptions(t *testing.T) {
	tests := []struct {
		input string
		want  Options
	}{
		{"vers=3,rsize=1048576", Options{"vers": "3", "rsize": "1048576"}},
		{"soft,hard", Options{"soft": "", "hard": ""}},
		{"tls,accesspoint=ap-xxx", Options{"tls": "", "accesspoint": "ap-xxx"}},
		{"", Options{}},
	}
	for _, tt := range tests {
		got := ParseOptions(tt.input)
		if len(got) != len(tt.want) {
			t.Errorf("ParseOptions(%q) got %d items, want %d", tt.input, len(got), len(tt.want))
			continue
		}
		for k, v := range tt.want {
			if got[k] != v {
				t.Errorf("ParseOptions(%q)[%q] = %q, want %q", tt.input, k, got[k], v)
			}
		}
	}
}

func TestSerializeOptions(t *testing.T) {
	opts := Options{
		"vers":       "3",
		"rsize":      "1048576",
		"wsize":      "1048576",
		"hard":       "",
		"tls":        "",
		"accesspoint": "ap-xxx",
		"proxy":      "127.0.1.1",
		"proxy_port": "12049",
	}
	got := SerializeOptions(opts)
	// tls, accesspoint, proxy, proxy_port are alinas-only and should be excluded
	notWant := []string{"tls", "accesspoint", "proxy", "proxy_port"}
	for _, nw := range notWant {
		if contains(got, nw) {
			t.Errorf("SerializeOptions should exclude %q, got %q", nw, got)
		}
	}
	want := []string{"vers=3", "rsize=1048576", "wsize=1048576", "hard"}
	for _, w := range want {
		if !contains(got, w) {
			t.Errorf("SerializeOptions should include %q, got %q", w, got)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestGetNFSMountOptions(t *testing.T) {
	opts := Options{}
	result := GetNFSMountOptions(opts)
	if result["vers"] != "3" {
		t.Errorf("default vers should be 3, got %q", result["vers"])
	}
	if result["rsize"] != "1048576" {
		t.Errorf("default rsize should be 1048576, got %q", result["rsize"])
	}
	if result["wsize"] != "1048576" {
		t.Errorf("default wsize should be 1048576, got %q", result["wsize"])
	}
	if _, ok := result["hard"]; !ok {
		t.Errorf("hard should be set by default")
	}
	if result["hard"] != "" {
		t.Errorf("hard should have empty value (flag), got %q", result["hard"])
	}
	if result["timeo"] != "600" {
		t.Errorf("default timeo should be 600, got %q", result["timeo"])
	}
	if result["retrans"] != "2" {
		t.Errorf("default retrans should be 2, got %q", result["retrans"])
	}
	if _, ok := result["noresvport"]; !ok {
		t.Errorf("noresvport should be set by default")
	}
}

func TestGetNFSMountOptionsV4(t *testing.T) {
	opts := Options{"vers": "4.0"}
	result := GetNFSMountOptions(opts)
	if result["vers"] != "4" {
		t.Errorf("vers should be 4 for 4.0 input, got %q", result["vers"])
	}
	if result["minorversion"] != "0" {
		t.Errorf("minorversion should be 0 for vers 4.0, got %q", result["minorversion"])
	}
}

func TestGetMountCmd(t *testing.T) {
	tests := []struct {
		vers string
		want string
	}{
		{"3", "/sbin/mount.nfs"},
		{"4", "/sbin/mount.nfs4"},
	}
	for _, tt := range tests {
		opts := Options{"vers": tt.vers}
		if got := GetMountCmd(opts); got != tt.want {
			t.Errorf("GetMountCmd(vers=%q) = %q, want %q", tt.vers, got, tt.want)
		}
	}
}

func TestSanitizeOptionsForLog(t *testing.T) {
	opts := Options{
		"access_key_id":     "AKIDabcdefghij",
		"access_key_secret": "SKsecret123456",
		"security_token":    "token123",
		"tls":               "",
		"vers":              "3",
	}
	sanitized := SanitizeOptionsForLog(opts)
	if sanitized["access_key_id"] != "AKIDabcdef***" {
		t.Errorf("access_key_id should be masked keeping 10 chars, got %q", sanitized["access_key_id"])
	}
	if sanitized["access_key_secret"] != "***" {
		t.Errorf("access_key_secret should be fully masked, got %q", sanitized["access_key_secret"])
	}
	if sanitized["security_token"] != "***" {
		t.Errorf("security_token should be fully masked, got %q", sanitized["security_token"])
	}
	if sanitized["tls"] != "" {
		t.Errorf("tls should not be masked, got %q", sanitized["tls"])
	}
	if sanitized["vers"] != "3" {
		t.Errorf("vers should not be masked, got %q", sanitized["vers"])
	}
}
