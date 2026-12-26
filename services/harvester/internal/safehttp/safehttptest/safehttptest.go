// Package safehttptest gives tests a safehttp client that talks to a handler instead of the network.
package safehttptest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// Clock is the time of a test client. It moves only when the client sleeps or the test sets it. It is safe for use
// from several goroutines.
type Clock struct {
	mu    sync.Mutex
	now   time.Time
	slept []time.Duration
}

// Now returns the time of the clock, which starts at 2026-12-25T00:00:00Z.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Set moves the clock to t.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// Slept returns every pause so far, in order.
func (c *Clock) Slept() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.slept...)
}

// sleep takes no time. It moves the clock and writes the pause down, unless the context is over.
func (c *Clock) sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.slept = append(c.slept, d)
	if d > 0 {
		c.now = c.now.Add(d)
	}
	return nil
}

// New returns a client that hands requests for hosts to handler instead of the network, and a clock that moves only
// when the client sleeps. Everything above the connection is the real code: allowed hosts, redirects, the size limit,
// retries and errors. The handler runs on a TLS server inside the test, and sees the listed host in r.Host.
func New(tb testing.TB, handler http.Handler, hosts ...string) (*safehttp.Client, *Clock) {
	tb.Helper()
	srv := httptest.NewTLSServer(handler)
	tb.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	clock := &Clock{now: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)}
	c := safehttp.New(hosts)
	c.UnsafeWireForTestsOnly(safehttp.Wiring{
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
		// The certificate of httptest is made for example.com, whatever host the test asks for.
		TLS:   &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12},
		Now:   clock.Now,
		Sleep: clock.sleep,
	})
	return c, clock
}
