package safehttp_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

func TestRefusedAddresses(t *testing.T) {
	refused := []string{
		// IPv4: private, loopback, link-local
		"10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255",
		"127.0.0.1", "127.255.255.255", "169.254.0.1", "169.254.169.254",
		// unspecified, this network, shared address space, protocol assignments, benchmarking, reserved, broadcast
		"0.0.0.0", "0.1.2.3", "0.255.255.255", "100.64.0.0", "100.100.100.100", "100.127.255.255",
		"192.0.0.0", "192.0.0.171", "192.0.0.255", "198.18.0.0", "198.19.255.255", "240.0.0.0", "250.1.1.1",
		"255.255.255.255",
		// multicast
		"224.0.0.1", "239.255.255.255",
		// documentation and the retired 6to4 relay
		"192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1",
		// IPv6 that is not an ordinary public address
		"::", "::1", "fe80::1", "fe80::abcd:1", "febf::1", "fc00::1", "fd12:3456::1", "ff02::1", "ff0e::1",
		"::127.0.0.1", "::8.8.8.8", "100::1", "2001:db8::1", "2001::1", "2001:2::1", "2001:10::1", "2001:1f:ffff::1", "2001:20::1", "2001:2f:ffff::1", "3fff::1",
		// IPv4 inside IPv6 with a refused address inside
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:192.168.1.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0",
		"::ffff:100.64.0.1", "::ffff:224.0.0.1", "::ffff:240.0.0.1",
		"64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::c0a8:101", "64:ff9b::6440:1", "64:ff9b::",
		"2002:7f00:1::", "2002:7f00:1::1", "2002:a00:1::", "2002:a9fe:a9fe::5", "2002:c0a8:1::", "2002:0:0::",
		// the part after the IPv4 address of a 6to4 or NAT64 address does not matter
		"2002:a00:1:1:1:1:1:1", "64:ff9b:1::1",
	}
	public := []string{
		"8.8.8.8", "1.1.1.1", "93.184.216.34", "140.82.112.3", "172.15.255.255", "172.32.0.0", "100.63.255.255",
		"100.128.0.0", "169.253.255.255", "169.255.0.0", "192.0.1.1", "192.167.255.255", "192.169.0.1",
		"198.17.255.255", "198.20.0.0", "223.255.255.255", "126.255.255.255", "128.0.0.1", "11.0.0.1",
		"2606:4700:4700::1111", "2a00:1450:4001:81b::200e", "2001:4860:4860::8888", "2620:0:861:ed1a::1",
		"::ffff:8.8.8.8", "::ffff:93.184.216.34",
		"64:ff9b::808:808", "64:ff9b::5db8:d822",
		"2002:808:808::", "2002:5db8:d822::1",
	}
	for _, s := range refused {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if !safehttp.RefusedAddress(a) {
			t.Errorf("%s is allowed, must be refused", s)
		}
		if err := safehttp.ControlCheck("tcp", netip.AddrPortFrom(a, 443).String()); !errors.Is(err, safehttp.ErrPrivateAddress) {
			t.Errorf("%s: the connection check returned %v", s, err)
		}
	}
	for _, s := range public {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if safehttp.RefusedAddress(a) {
			t.Errorf("%s is refused, must be allowed", s)
		}
		if err := safehttp.ControlCheck("tcp", netip.AddrPortFrom(a, 443).String()); err != nil {
			t.Errorf("%s: the connection check returned %v", s, err)
		}
	}
}

func TestRefusedAddressWithAZone(t *testing.T) {
	for _, s := range []string{"fe80::1%eth0", "ff02::1%lo", "::1%lo"} {
		if !safehttp.RefusedAddress(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	if safehttp.RefusedAddress(netip.MustParseAddr("2606:4700:4700::1111%eth0")) {
		t.Error("a public address with a zone is refused")
	}
}

func TestConnectionCheckRefusesWhatItCannotRead(t *testing.T) {
	for _, tc := range []struct{ network, address string }{
		{"tcp", "example.com:443"}, // a name, never a resolved address
		{"tcp", ""},
		{"tcp", "8.8.8.8"}, // no port
		{"tcp", "[::1]"},
		{"unix", "/var/run/docker.sock"},
		{"unix", "8.8.8.8:443"},
		{"udp", "8.8.8.8:53"},
		{"ip4:icmp", "8.8.8.8:0"},
		{"", "8.8.8.8:443"},
	} {
		if err := safehttp.ControlCheck(tc.network, tc.address); !errors.Is(err, safehttp.ErrPrivateAddress) {
			t.Errorf("%s %q: %v", tc.network, tc.address, err)
		}
	}
	for _, network := range []string{"tcp", "tcp4", "tcp6"} {
		if err := safehttp.ControlCheck(network, "8.8.8.8:443"); err != nil {
			t.Errorf("%s: %v", network, err)
		}
	}
}
