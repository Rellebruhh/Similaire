package safehttp

import (
	"context"
	"net"
	"net/netip"
	"time"
)

// Everything the tests of package safehttp_test need from inside.

var RefusedAddress = refusedAddress

func ControlCheck(network, address string) error { return checkConnection(network, address, nil) }

// RawDial uses the real dialer with its address check, on any port and for any name.
func RawDial(c *Client, ctx context.Context, network, address string) (net.Conn, error) {
	return c.dialer.DialContext(ctx, network, address)
}

func SetReplyTimeout(c *Client, d time.Duration) { c.replyTimeout = d }

func Limits(c *Client) (connect, handshake, answer, reply time.Duration) {
	return c.dialer.Timeout, c.transport.TLSHandshakeTimeout, c.transport.ResponseHeaderTimeout, c.replyTimeout
}

func HasProxy(c *Client) bool { return c.transport.Proxy != nil }

func HasCookieJar(c *Client) bool { return c.http.Jar != nil }

func Public(s string) bool { return !refusedAddress(netip.MustParseAddr(s)) }

// DialChecked is the dial function the transport uses: the listed-host check, then the connection.
func DialChecked(c *Client, ctx context.Context, network, address string) (net.Conn, error) {
	return c.dial(ctx, network, address)
}
