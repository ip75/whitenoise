package geodata

import (
	"fmt"
	"net"
	"net/netip"

	"go4.org/netipx"
)

// IPSetFromGeoIP builds a netipx.IPSet from CIDR list in a GeoIP message.
func IPSetFromGeoIP(g *GeoIP) (*netipx.IPSet, error) {
	var b netipx.IPSetBuilder
	for _, c := range g.GetCidr() {
		if len(c.GetIp()) != 4 && len(c.GetIp()) != 16 {
			continue
		}
		addr, ok := netip.AddrFromSlice(c.GetIp())
		if !ok {
			continue
		}
		bits := int(c.GetPrefix())
		if addr.Is4() {
			if bits < 0 || bits > 32 {
				continue
			}
		} else {
			if bits < 0 || bits > 128 {
				continue
			}
		}
		pref, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		b.AddPrefix(pref)
	}
	return b.IPSet()
}

// IPSetFromCIDR parses a CIDR string into a single-prefix IPSet.
func IPSetFromCIDR(cidr string) (*netipx.IPSet, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	return IPSetFromPrefix(p)
}

// IPSetFromPrefix builds an IPSet containing one prefix.
func IPSetFromPrefix(p netip.Prefix) (*netipx.IPSet, error) {
	var b netipx.IPSetBuilder
	b.AddPrefix(p)
	return b.IPSet()
}

// StdIPToAddr converts net.IP to netip.Addr.
func StdIPToAddr(ip net.IP) (netip.Addr, bool) {
	if ip4 := ip.To4(); ip4 != nil {
		return netip.AddrFrom4([4]byte(ip4)), true
	}
	if len(ip) == net.IPv6len {
		var a [16]byte
		copy(a[:], ip)
		return netip.AddrFrom16(a), true
	}
	return netip.Addr{}, false
}

// ParseIPCIDR parses "ip" or "ip/prefix" into a prefix.
func ParseIPCIDR(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("parse ip %q: %w", s, err)
	}
	if a.Is4() {
		return a.Prefix(32)
	}
	return a.Prefix(128)
}
