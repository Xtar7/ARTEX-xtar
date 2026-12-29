package db

import (
	"net"
	"testing"
)

func TestHostAllowlistAllows(t *testing.T) {
	_, cidr, err := net.ParseCIDR("10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	allow := &HostAllowlist{
		Domains: []string{"example.com", "corp.internal"},
		IPs:     []net.IP{net.ParseIP("127.0.0.1")},
		CIDRs:   []*net.IPNet{cidr},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"api.example.com", true},
		{"API.Example.com.", true},
		{"evil-example.com", false},
		{"example.com.evil.net", false},
		{"corp.internal", true},
		{"127.0.0.1", true},
		{"127.0.0.2", false},
		{"10.0.0.7", true},
		{"10.0.1.7", false},
		{"", false},
	}
	for _, c := range cases {
		if got := allow.Allows(c.host); got != c.want {
			t.Fatalf("Allows(%q)=%v want %v", c.host, got, c.want)
		}
	}
	var nilAllow *HostAllowlist
	if nilAllow.Allows("example.com") {
		t.Fatal("nil allowlist must deny")
	}
	if !(&HostAllowlist{}).Empty() || !nilAllow.Empty() || allow.Empty() {
		t.Fatal("Empty() mismatch")
	}
}
