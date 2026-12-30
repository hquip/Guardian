package shared

import "testing"

func TestIsPublicIP(t *testing.T) {
	nonPublic := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "0.0.0.0",
		"::1", "::", "fc00::1", "fd12::1", "fe80::1", "ff02::1",
		"fe00::", "fe00::1", "fec0::1",
	}
	for _, ip := range nonPublic {
		if IsPublicIP(ip) {
			t.Errorf("IsPublicIP(%q) = true, want false", ip)
		}
	}
	public := []string{
		"1.1.1.1", "8.8.8.8", "198.51.100.20",
		"2606:4700:4700::1111", "2001:4860:4860::8888",
	}
	for _, ip := range public {
		if !IsPublicIP(ip) {
			t.Errorf("IsPublicIP(%q) = false, want true", ip)
		}
	}
}
