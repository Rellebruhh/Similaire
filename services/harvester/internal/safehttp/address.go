package safehttp

import (
	"net/netip"
	"syscall"
)

// IPv4 ranges that are not an ordinary public address. Private, loopback, link-local, multicast and the rest of the
// reserved space are here as one table, so one test can cover all of it.
var refusedV4 = mustPrefixes(
	"0.0.0.0/8",       // this network, and the unspecified address
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // shared address space of carriers, also used inside clouds
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, and the metadata service of every cloud
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // old 6to4 relays
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, and the broadcast address
)

// IPv6 ranges inside 2000::/3, the only part that holds ordinary public addresses, that still are not one.
var refusedV6 = mustPrefixes(
	"2001::/32",     // Teredo: carries an IPv4 address that is hidden from the check
	"2001:2::/48",   // benchmarking
	"2001:10::/28",  // ORCHID
	"2001:20::/28",  // ORCHIDv2
	"2001:db8::/32", // documentation
	"3fff::/20",     // documentation
)

var (
	globalV6  = netip.MustParsePrefix("2000::/3")
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour = netip.MustParsePrefix("2002::/16")
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// refusedAddress reports whether the client must not connect to a. It is a list of what is allowed in the end, for IPv6:
// everything outside 2000::/3 is refused, which covers unique-local, link-local and multicast addresses and the rest.
// The three IPv6 forms that carry an IPv4 address are judged by that address, so a name cannot reach 10.0.0.1 by
// being written as ::ffff:10.0.0.1, 64:ff9b::a00:1 or 2002:a00:1::.
func refusedAddress(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.WithZone("")
	if a.Is4In6() {
		a = a.Unmap()
	}
	if a.Is4() {
		return inAny(refusedV4, a)
	}
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return inAny(refusedV4, netip.AddrFrom4([4]byte(b[12:16])))
	case sixToFour.Contains(a):
		return inAny(refusedV4, netip.AddrFrom4([4]byte(b[2:6])))
	case !globalV6.Contains(a):
		return true
	}
	return inAny(refusedV6, a)
}

func inAny(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// checkConnection is the Control function of the dialer. It runs for every address a name resolves to, right before
// the connection is made, so it sees the real address and not the name. That also catches a listed name whose DNS
// answer was changed to point inside the network.
func checkConnection(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return ErrPrivateAddress
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || refusedAddress(ap.Addr()) {
		return ErrPrivateAddress
	}
	return nil
}
