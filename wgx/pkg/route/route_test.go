package route

import (
	"net/netip"
	"testing"

	"wgx/pkg/proto"
)

func TestComputeAllowedIPsModes(t *testing.T) {
	vpnSubnet := netip.MustParsePrefix("10.254.0.0/24")

	// Global includes everything including LAN.
	global, err := ComputeAllowedIPs(proto.RouteModeGlobal, vpnSubnet, CustomRules{})
	if err != nil {
		t.Fatalf("global: %v", err)
	}
	if len(global) != 1 || global[0] != netip.MustParsePrefix("0.0.0.0/0") {
		t.Fatalf("global = %v, want [0.0.0.0/0]", global)
	}

	// ExcludeLAN drops private/CGNAT/multicast/link-local while keeping VPN subnet & public internet.
	excl, err := ComputeAllowedIPs(proto.RouteModeExcludeLAN, vpnSubnet, CustomRules{})
	if err != nil {
		t.Fatalf("exclude_lan: %v", err)
	}
	mustExclude := []string{"192.168.1.1", "10.0.0.1", "10.253.0.1", "172.16.5.5", "100.64.0.1", "169.254.1.1", "224.0.0.1", "127.0.0.1", "255.255.255.255"}
	for _, ip := range mustExclude {
		addr := netip.MustParseAddr(ip)
		if ContainsAddr(excl, addr) {
			t.Fatalf("exclude_lan unexpectedly contains %s", ip)
		}
	}
	mustInclude := []string{"10.254.0.1", "10.254.0.2", "1.1.1.1", "8.8.8.8", "203.0.113.10", "172.32.0.1", "100.128.0.1"}
	for _, ip := range mustInclude {
		addr := netip.MustParseAddr(ip)
		if !ContainsAddr(excl, addr) {
			t.Fatalf("exclude_lan missing expected %s", ip)
		}
	}

	// Verify no overlaps among resulting prefixes.
	for i := 0; i < len(excl); i++ {
		for j := i + 1; j < len(excl); j++ {
			if excl[i].Overlaps(excl[j]) {
				t.Fatalf("overlapping prefixes in exclude_lan output: %s and %s", excl[i], excl[j])
			}
		}
	}
}

func TestCustomModesAndParseCIDRList(t *testing.T) {
	vpnSubnet := netip.MustParsePrefix("10.254.0.0/24")

	cidrs, err := ParseCIDRList([]string{
		"# comment",
		"1.2.3.4, 203.0.113.0/24",
		"  ",
		"203.0.113.128/25 # duplicate/subsumed",
	})
	if err != nil {
		t.Fatalf("ParseCIDRList: %v", err)
	}
	if len(cidrs) != 2 {
		t.Fatalf("expected 2 merged cidrs, got %v", cidrs)
	}

	// Only mode: only VPN subnet + custom CIDRs enter tunnel.
	only, err := ComputeAllowedIPs(proto.RouteModeCustom, vpnSubnet, CustomRules{
		Mode:  CustomModeOnly,
		CIDRs: cidrs,
	})
	if err != nil {
		t.Fatalf("custom only: %v", err)
	}
	if !ContainsAddr(only, netip.MustParseAddr("10.254.0.5")) || !ContainsAddr(only, netip.MustParseAddr("1.2.3.4")) || !ContainsAddr(only, netip.MustParseAddr("203.0.113.42")) {
		t.Fatalf("custom only missing target: %v", only)
	}
	if ContainsAddr(only, netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("custom only unexpectedly contains 8.8.8.8")
	}

	// Bypass mode: exclude LAN + custom CIDRs, keep VPN subnet & everything else.
	bypass, err := ComputeAllowedIPs(proto.RouteModeCustom, vpnSubnet, CustomRules{
		Mode:       CustomModeBypass,
		ExcludeLAN: true,
		CIDRs:      cidrs,
	})
	if err != nil {
		t.Fatalf("custom bypass: %v", err)
	}
	if ContainsAddr(bypass, netip.MustParseAddr("1.2.3.4")) || ContainsAddr(bypass, netip.MustParseAddr("203.0.113.50")) || ContainsAddr(bypass, netip.MustParseAddr("192.168.10.1")) {
		t.Fatalf("custom bypass failed to exclude targets")
	}
	if !ContainsAddr(bypass, netip.MustParseAddr("10.254.0.1")) || !ContainsAddr(bypass, netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("custom bypass dropped expected addresses")
	}

	if _, err := ParseCIDRList([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected ParseCIDRList error on invalid input")
	}
}

func TestMergeSiblings(t *testing.T) {
	merged := MergePrefixes([]netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/24"),
		netip.MustParsePrefix("192.168.1.0/24"),
	})
	if len(merged) != 1 || merged[0] != netip.MustParsePrefix("192.168.0.0/23") {
		t.Fatalf("merged = %v, want [192.168.0.0/23]", merged)
	}
}

func TestDomainMatcher(t *testing.T) {
	m, err := NewDomainMatcher([]string{
		"# rules",
		"Exact.Example.com",
		"*.sub.org",
		".suffix.net",
	})
	if err != nil {
		t.Fatalf("NewDomainMatcher: %v", err)
	}

	cases := []struct {
		host string
		want bool
	}{
		{"exact.example.com", true},
		{"EXACT.EXAMPLE.COM.", true},
		{"a.exact.example.com", false},
		{"api.sub.org", true},
		{"deep.api.sub.org", true},
		{"sub.org", false},
		{"suffix.net", true},
		{"cdn.suffix.net", true},
		{"notsuffix.net", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := m.Match(tc.host); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	if _, err := NewDomainMatcher([]string{"foo.*.bar"}); err == nil {
		t.Fatal("expected mid-label wildcard error")
	}
}
