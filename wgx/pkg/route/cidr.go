package route

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"wgx/pkg/proto"
)

// CustomMode defines whether CustomRules specify bypass (direct) targets or proxy-only targets.
type CustomMode string

const (
	CustomModeBypass CustomMode = "bypass"
	CustomModeOnly   CustomMode = "only"
)

// CustomRules configures custom IP/CIDR and domain split-tunnel behavior.
type CustomRules struct {
	Mode       CustomMode     `json:"mode"`
	ExcludeLAN bool           `json:"excludeLan"`
	CIDRs      []netip.Prefix `json:"cidrs,omitempty"`
	Domains    []string       `json:"domains,omitempty"`
}

var (
	allIPv4 = netip.MustParsePrefix("0.0.0.0/0")

	defaultExcludedLANv4 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
)

// DefaultExcludedLANv4 returns a copy of standard private, CGNAT, loopback, link-local,
// multicast, and broadcast IPv4 ranges excluded in exclude_lan mode.
func DefaultExcludedLANv4() []netip.Prefix {
	out := make([]netip.Prefix, len(defaultExcludedLANv4))
	copy(out, defaultExcludedLANv4)
	return out
}

// ComputeAllowedIPs computes the normalized tunnel route prefixes for mode while always
// preserving vpnSubnet inside the tunnel.
func ComputeAllowedIPs(mode proto.RouteMode, vpnSubnet netip.Prefix, custom CustomRules) ([]netip.Prefix, error) {
	if !vpnSubnet.IsValid() {
		return nil, errors.New("vpnSubnet must be a valid CIDR prefix")
	}
	vpnSubnet = vpnSubnet.Masked()
	if mode == "" {
		mode = proto.RouteModeExcludeLAN
	}

	switch mode {
	case proto.RouteModeGlobal:
		return MergePrefixes([]netip.Prefix{allIPv4, vpnSubnet}), nil

	case proto.RouteModeExcludeLAN:
		routed := SubtractPrefixes([]netip.Prefix{allIPv4}, defaultExcludedLANv4)
		routed = append(routed, vpnSubnet)
		return MergePrefixes(routed), nil

	case proto.RouteModeCustom:
		cMode := custom.Mode
		if cMode == "" {
			cMode = CustomModeBypass
		}
		switch cMode {
		case CustomModeBypass:
			excludes := make([]netip.Prefix, 0, len(custom.CIDRs)+len(defaultExcludedLANv4))
			if custom.ExcludeLAN {
				excludes = append(excludes, defaultExcludedLANv4...)
			}
			excludes = append(excludes, custom.CIDRs...)
			routed := SubtractPrefixes([]netip.Prefix{allIPv4}, excludes)
			routed = append(routed, vpnSubnet)
			return MergePrefixes(routed), nil

		case CustomModeOnly:
			routed := make([]netip.Prefix, 0, len(custom.CIDRs)+1)
			routed = append(routed, vpnSubnet)
			routed = append(routed, custom.CIDRs...)
			return MergePrefixes(routed), nil

		default:
			return nil, fmt.Errorf("unsupported custom mode %q", cMode)
		}

	default:
		return nil, fmt.Errorf("unsupported route mode %q", mode)
	}
}

// SubtractPrefixes returns all prefixes in base with every prefix in exclude removed,
// canonicalized and merged.
func SubtractPrefixes(base, exclude []netip.Prefix) []netip.Prefix {
	current := MergePrefixes(base)
	cleanEx := MergePrefixes(exclude)
	for _, ex := range cleanEx {
		var next []netip.Prefix
		for _, p := range current {
			next = append(next, subtractOne(p, ex)...)
		}
		current = next
		if len(current) == 0 {
			break
		}
	}
	return MergePrefixes(current)
}

func subtractOne(p, ex netip.Prefix) []netip.Prefix {
	p = p.Masked()
	ex = ex.Masked()
	if p.Addr().Is4() != ex.Addr().Is4() || !p.Overlaps(ex) {
		return []netip.Prefix{p}
	}
	if ex.Bits() <= p.Bits() {
		return nil
	}
	left, right := splitPrefix(p)
	var out []netip.Prefix
	if left.Overlaps(ex) {
		out = append(out, subtractOne(left, ex)...)
	} else {
		out = append(out, left)
	}
	if right.Overlaps(ex) {
		out = append(out, subtractOne(right, ex)...)
	} else {
		out = append(out, right)
	}
	return out
}

func splitPrefix(p netip.Prefix) (left, right netip.Prefix) {
	bits := p.Bits()
	raw := p.Addr().AsSlice()
	leftAddr, _ := netip.AddrFromSlice(raw)
	left = netip.PrefixFrom(leftAddr, bits+1)

	rightRaw := append([]byte(nil), raw...)
	rightRaw[bits/8] |= 1 << (7 - uint(bits%8))
	rightAddr, _ := netip.AddrFromSlice(rightRaw)
	right = netip.PrefixFrom(rightAddr, bits+1)
	return left, right
}

// MergePrefixes deduplicates, drops subsumed prefixes, coalesces adjacent sibling blocks,
// and returns prefixes in canonical sorted order.
func MergePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		m := p.Masked()
		if m.Addr().Is4() {
			v4 = append(v4, m)
		} else {
			v6 = append(v6, m)
		}
	}
	out := make([]netip.Prefix, 0, len(v4)+len(v6))
	out = append(out, mergeFamily(v4)...)
	out = append(out, mergeFamily(v6)...)
	return out
}

func mergeFamily(list []netip.Prefix) []netip.Prefix {
	if len(list) == 0 {
		return nil
	}

	sortPrefixes := func(s []netip.Prefix) {
		sort.Slice(s, func(i, j int) bool {
			cmp := bytes.Compare(s[i].Addr().AsSlice(), s[j].Addr().AsSlice())
			if cmp != 0 {
				return cmp < 0
			}
			return s[i].Bits() < s[j].Bits()
		})
	}

	sortPrefixes(list)
	deduped := list[:0]
	for _, p := range list {
		if len(deduped) > 0 {
			last := deduped[len(deduped)-1]
			if last.Overlaps(p) && last.Bits() <= p.Bits() {
				continue
			}
		}
		deduped = append(deduped, p)
	}

	for {
		merged := false
		next := make([]netip.Prefix, 0, len(deduped))
		for i := 0; i < len(deduped); i++ {
			if i+1 < len(deduped) {
				if parent, ok := tryMergeSiblings(deduped[i], deduped[i+1]); ok {
					next = append(next, parent)
					i++
					merged = true
					continue
				}
			}
			next = append(next, deduped[i])
		}
		deduped = next
		if !merged {
			break
		}
	}
	return deduped
}

func tryMergeSiblings(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() != b.Bits() || a.Bits() == 0 {
		return netip.Prefix{}, false
	}
	parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
	left, right := splitPrefix(parent)
	if a == left && b == right {
		return parent, true
	}
	return netip.Prefix{}, false
}

// ContainsAddr reports whether addr falls within any prefix in prefixes.
func ContainsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ParseCIDRList parses CIDR ranges or bare IP addresses from lines (ignoring blanks and # comments).
func ParseCIDRList(lines []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, line := range lines {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
		})
		for _, token := range fields {
			if token == "" {
				continue
			}
			if p, err := netip.ParsePrefix(token); err == nil {
				out = append(out, p.Masked())
				continue
			}
			if addr, err := netip.ParseAddr(token); err == nil {
				unmapped := addr.Unmap()
				out = append(out, netip.PrefixFrom(unmapped, unmapped.BitLen()))
				continue
			}
			return nil, fmt.Errorf("invalid IP or CIDR %q", token)
		}
	}
	return MergePrefixes(out), nil
}
