package safehttp

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

// Wiring replaces parts of a client for tests. A field that is nil changes nothing.
type Wiring struct {
	// Dial replaces the dialer, and with it the check of addresses. The check that only listed names on port 443 are
	// dialed stays.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// TLS replaces the TLS settings, to trust a test certificate.
	TLS *tls.Config
	// Now and Sleep replace the clock.
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
}

// UnsafeWireForTestsOnly is for package safehttptest and tests of this package. It takes away the address check and
// can take away the certificate check, so a test in this repository greps for its name: no other non-test file may use it.
// Call it before the client is used.
func (c *Client) UnsafeWireForTestsOnly(w Wiring) {
	if w.Dial != nil {
		c.dialRaw = w.Dial
	}
	if w.TLS != nil {
		c.transport.TLSClientConfig = w.TLS.Clone()
	}
	if w.Now != nil {
		c.now = w.Now
	}
	if w.Sleep != nil {
		c.sleep = w.Sleep
	}
}
