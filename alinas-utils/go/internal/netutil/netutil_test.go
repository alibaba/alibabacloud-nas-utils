package netutil

import "testing"

func TestIPIsUsedByNames(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		// Non-TLS final state file: "fsID.ip" — suffix match.
		{"alinas-xxx.127.0.1.5", "127.0.1.5", true},
		// Non-TLS temp state file: "~fsID.ip" — suffix match.
		{"~alinas-xxx.127.0.1.5", "127.0.1.5", true},
		// TLS final state file: "fsID.tls.ip-uuid" — contains ".ip-".
		{"alinas-xxx.tls.127.0.1.5-abc123", "127.0.1.5", true},
		// TLS temp state file: "~fsID.tls.ip-uuid" — contains ".ip-".
		{"~alinas-xxx.tls.127.0.1.5-abc123", "127.0.1.5", true},
		// Different IP in the same range — should not match.
		{"alinas-xxx.tls.127.0.1.50-abc123", "127.0.1.5", false},
		{"alinas-xxx.tls.127.0.1.55-abc123", "127.0.1.5", false},
		// Different IP entirely.
		{"alinas-xxx.tls.127.0.2.1-abc123", "127.0.1.5", false},
		// Non-state files should not trigger false positives.
		{"stunnel-config.alinas-xxx.tls.127.0.1.5-abc123", "127.0.1.5", true},
		{"random.lock", "127.0.1.5", false},
	}

	for _, tt := range tests {
		got := ipIsUsedByNames(tt.ip, []string{tt.name})
		if got != tt.want {
			t.Errorf("ipIsUsedByNames(%q, [%q]) = %v, want %v",
				tt.ip, tt.name, got, tt.want)
		}
	}
}

func TestIPIsUsedByNamesMultiple(t *testing.T) {
	names := []string{
		"alinas-fs1.127.0.1.1",
		"~alinas-fs2.tls.127.0.1.2-uuid",
		"alinas-fs3.tls.127.0.1.3-xyz",
		"alinas.lock",
	}
	for _, ip := range []string{"127.0.1.1", "127.0.1.2", "127.0.1.3"} {
		if !ipIsUsedByNames(ip, names) {
			t.Errorf("ip %q should be detected as used", ip)
		}
	}
	for _, ip := range []string{"127.0.1.4", "127.0.1.10", "127.0.2.1"} {
		if ipIsUsedByNames(ip, names) {
			t.Errorf("ip %q should not be detected as used", ip)
		}
	}
}
