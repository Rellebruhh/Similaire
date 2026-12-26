package safehttp_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// These tests use a real TLS server on 127.0.0.1 and the real connection code. They are the reason
// safehttptest does not have to prove anything about connections.

// tlsServer starts a real TLS server and counts the connections it accepts.
func tlsServer(t *testing.T, h http.Handler) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &conns
}

// slowClose is a connection whose Close waits. Go sends its goodbye over TLS first and closes the socket a moment
// later; with the wait that moment is long enough for the test to see what a server does in between, every time.
type slowClose struct {
	net.Conn
	wait time.Duration
}

func (c slowClose) Close() error {
	time.Sleep(c.wait)
	return c.Conn.Close()
}

// wired returns a client that reaches srv for every listed host, through real TLS. trust says whether the client knows
// the certificate of the server. dialed collects the addresses the client asked to connect to.
func wired(t *testing.T, srv *httptest.Server, trust bool, hosts ...string) (c *safehttp.Client, dialed *[]string, sleeps *[]time.Duration) {
	t.Helper()
	return wiredWith(t, srv, trust, 0, hosts...)
}

func wiredWith(t *testing.T, srv *httptest.Server, trust bool, closeWait time.Duration, hosts ...string) (c *safehttp.Client, dialed *[]string, sleeps *[]time.Duration) {
	t.Helper()
	var mu sync.Mutex
	dialed, sleeps = new([]string), new([]time.Duration)
	var cfg *tls.Config
	if trust {
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		cfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	c = safehttp.New(hosts)
	c.UnsafeWireForTestsOnly(safehttp.Wiring{
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			*dialed = append(*dialed, address)
			mu.Unlock()
			conn, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			if err == nil && closeWait > 0 {
				return slowClose{conn, closeWait}, nil
			}
			return conn, err
		},
		TLS: cfg,
		Sleep: func(ctx context.Context, d time.Duration) error {
			mu.Lock()
			*sleeps = append(*sleeps, d)
			mu.Unlock()
			return ctx.Err()
		},
	})
	return c, dialed, sleeps
}

func TestRealTLSReachesAListedHost(t *testing.T) {
	// The certificate of httptest is made for example.com, so this is also the positive control for the tests below.
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello "+r.Host) }))
	c, dialed, _ := wired(t, srv, true, "example.com")
	reply, err := c.Get(t.Context(), "https://example.com/x", nil, 100)
	if err != nil || string(reply.Body) != "hello example.com" {
		t.Fatalf("%v, %v", reply, err)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "example.com:443" {
		t.Errorf("dialed %v, want example.com:443", *dialed)
	}
}

func TestRefusesCertificateOfAnotherHost(t *testing.T) {
	var hits atomic.Int32
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	c, dialed, sleeps := wired(t, srv, true, "wrong.example.org") // the certificate is for example.com
	reply, err := c.Get(t.Context(), "https://wrong.example.org/exports/SECRETKEY/x", nil, 100)
	if reply != nil || !errors.Is(err, safehttp.ErrCertificate) {
		t.Fatalf("got %v, %v; want ErrCertificate", reply, err)
	}
	if hits.Load() != 0 {
		t.Errorf("a request was sent over a connection with the wrong certificate")
	}
	if len(*dialed) != 1 || len(*sleeps) != 0 {
		t.Errorf("a wrong certificate was tried again: dialed %v, paused %v", *dialed, *sleeps)
	}
	assertClean(t, "wrong certificate", err, secrets...)
}

func TestRefusesCertificateOfUnknownMaker(t *testing.T) {
	var hits atomic.Int32
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	c, _, sleeps := wired(t, srv, false, "example.com") // the system's roots do not know this certificate
	_, err := c.Get(t.Context(), "https://example.com/exports/SECRETKEY/x", nil, 100)
	if !errors.Is(err, safehttp.ErrCertificate) {
		t.Fatalf("got %v; want ErrCertificate", err)
	}
	if hits.Load() != 0 || len(*sleeps) != 0 {
		t.Errorf("hits %d, pauses %v", hits.Load(), *sleeps)
	}
	assertClean(t, "unknown maker", err, secrets...)
}

func TestRefusesPlainHTTP(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("plain server was reached") }))
	defer plain.Close()
	c := safehttp.New([]string{"127.0.0.1", "localhost"})
	var conns atomic.Int32
	c.UnsafeWireForTestsOnly(safehttp.Wiring{Dial: func(context.Context, string, string) (net.Conn, error) {
		conns.Add(1)
		return nil, errors.New("nothing may connect")
	}})
	for _, u := range []string{plain.URL + "/a", strings.Replace(plain.URL, "127.0.0.1", "localhost", 1) + "/a"} {
		if _, err := c.Get(t.Context(), u, nil, 10); !errors.Is(err, safehttp.ErrNotHTTPS) {
			t.Errorf("%s: %v", u, err)
		}
		if _, err := c.Post(t.Context(), u, nil, nil, 10); !errors.Is(err, safehttp.ErrNotHTTPS) {
			t.Errorf("post %s: %v", u, err)
		}
	}
	if conns.Load() != 0 {
		t.Errorf("%d connections were tried", conns.Load())
	}
}

func TestRefusesRedirectFromHTTPSToHTTP(t *testing.T) {
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plainHits.Add(1) }))
	defer plain.Close()
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com:"+strings.Split(plain.URL, ":")[2]+"/x", http.StatusFound)
	}))
	c, dialed, _ := wired(t, srv, true, "example.com")
	if _, err := c.Get(t.Context(), "https://example.com/start", nil, 10); !errors.Is(err, safehttp.ErrRedirect) {
		t.Fatalf("got %v", err)
	}
	if plainHits.Load() != 0 || len(*dialed) != 1 {
		t.Errorf("the plain server was reached (%d) or a second connection was made (%v)", plainHits.Load(), *dialed)
	}
}

func TestRefusesPrivateAddressOnALiveServer(t *testing.T) {
	var hits atomic.Int32
	srv, conns := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	c := safehttp.New([]string{"example.com"})
	for _, network := range []string{"tcp", "tcp4"} {
		conn, err := safehttp.RawDial(c, t.Context(), network, srv.Listener.Addr().String())
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, safehttp.ErrPrivateAddress) {
			t.Errorf("%s: dialing a live server on 127.0.0.1 gave %v", network, err)
		}
	}
	if conns.Load() != 0 || hits.Load() != 0 {
		t.Errorf("the live server saw %d connections, %d requests", conns.Load(), hits.Load())
	}
}

func TestRefusesLoopbackLiteralsEvenWhenListed(t *testing.T) {
	// A listed host that is an address is still not allowed to be a private one. The check is in the connection.
	for _, h := range []string{"127.0.0.1", "[::1]"} {
		name := strings.Trim(h, "[]")
		c := safehttp.New([]string{name})
		_, err := c.Get(t.Context(), "https://"+h+"/exports/SECRETKEY", nil, 10)
		if !errors.Is(err, safehttp.ErrPrivateAddress) {
			t.Errorf("%s: %v", h, err)
		}
		assertClean(t, h, err, secrets...)
	}
}

func TestRefusesANameThatResolvesToAPrivateAddress(t *testing.T) {
	// localhost is in every hosts file, so this resolves without touching the network.
	c := safehttp.New([]string{"localhost"})
	start := time.Now()
	reply, err := c.Get(t.Context(), "https://localhost/exports/SECRETKEY/recent.csv", nil, 10)
	if reply != nil || !errors.Is(err, safehttp.ErrPrivateAddress) {
		t.Fatalf("got %v, %v; want ErrPrivateAddress", reply, err)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("a refused address was tried again and waited for")
	}
	assertClean(t, "localhost", err, secrets...)
}

func TestPostChecksTheAddressToo(t *testing.T) {
	c := safehttp.New([]string{"localhost"})
	if _, err := c.Post(t.Context(), "https://localhost/", nil, []byte("x"), 10); !errors.Is(err, safehttp.ErrPrivateAddress) {
		t.Fatalf("post: %v", err)
	}
}

func TestDialsOnlyListedNamesOnPort443(t *testing.T) {
	c := safehttp.New([]string{"api.example.org"})
	var dialed []string
	c.UnsafeWireForTestsOnly(safehttp.Wiring{Dial: func(_ context.Context, _, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		return nil, errors.New("closed")
	}, Sleep: func(context.Context, time.Duration) error { return nil }})
	_, _ = c.Get(t.Context(), "https://API.example.org/", nil, 10)
	_, _ = c.Get(t.Context(), "https://api.example.org:443/", nil, 10)
	_, _ = c.Get(t.Context(), "https://other.example.org/", nil, 10)
	_, _ = c.Get(t.Context(), "https://api.example.org:8443/", nil, 10)
	for _, d := range dialed {
		if d != "api.example.org:443" && d != "API.example.org:443" {
			t.Errorf("dialed %q", d)
		}
	}
	if len(dialed) != 6 { // two good addresses, three tries each
		t.Errorf("dialed %v", dialed)
	}
}

func TestNoProxyFromTheEnvironment(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxyHits.Add(1) }))
	defer proxy.Close()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	if safehttp.HasProxy(safehttp.New([]string{"example.com"})) {
		t.Fatal("the transport has a proxy function")
	}
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "direct") }))
	c, dialed, _ := wired(t, srv, true, "example.com")
	reply, err := c.Get(t.Context(), "https://example.com/", nil, 100)
	if err != nil || string(reply.Body) != "direct" {
		t.Fatalf("%v, %v", reply, err)
	}
	if len(*dialed) != 1 || (*dialed)[0] != "example.com:443" {
		t.Errorf("dialed %v: the address check must see the host, not a proxy", *dialed)
	}
	if proxyHits.Load() != 0 {
		t.Error("the proxy was used")
	}
}

func TestTimesAndKeepsNothing(t *testing.T) {
	c := safehttp.New([]string{"example.com"})
	connect, handshake, answer, reply := safehttp.Limits(c)
	if connect != 10*time.Second || handshake != 10*time.Second || answer != 60*time.Second || reply != 10*time.Minute {
		t.Errorf("connect %v, handshake %v, answer %v, reply %v", connect, handshake, answer, reply)
	}
}

func TestOneTryEndsAtTheLimitOfTheWholeReply(t *testing.T) {
	// The limit is short, so how far the try got when it ends is up to the machine: before the connection stands, in
	// the headers or in the body. Whichever it is, the outcome must be the same, and it is counted by the connections
	// made and not by the requests that reached the handler. The server ends its answer properly when the client goes
	// away, and the connection closes slowly, so a client that looked only at what it read would take it for whole.
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("start of a long reply"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		w.Write([]byte(", and the end"))
	}))
	c, dialed, sleeps := wiredWith(t, srv, true, 20*time.Millisecond, "example.com")
	safehttp.SetReplyTimeout(c, 250*time.Millisecond)
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second) // a client without the limit fails here, not by hanging
	defer cancel()
	reply, err := c.Get(ctx, "https://example.com/exports/SECRETKEY", nil, 1<<20)
	if reply != nil || !errors.Is(err, safehttp.ErrNetwork) || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("got %v, %v", reply, err)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Error("the limit of one try looks like the caller's own deadline")
	}
	if len(*dialed) != 3 {
		t.Errorf("%d connections, want 3: a try that ran out of time is repeated", len(*dialed))
	}
	if len(*sleeps) != 2 || (*sleeps)[0] != time.Second || (*sleeps)[1] != 4*time.Second {
		t.Errorf("pauses %v", *sleeps)
	}
	if time.Since(start) > 10*time.Second {
		t.Error("the test really waited")
	}
	assertClean(t, "timeout", err, secrets...)
}

func TestACallersDeadlineEndsAllTries(t *testing.T) {
	// The deadline passes when the test says so: after the first part of the body, at which point the server ends its
	// answer properly. No timer, so no machine is too slow for it.
	var hits atomic.Int32
	ctx, expire := expiring(t.Context())
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte("start of a long reply"))
		w.(http.Flusher).Flush()
		time.Sleep(30 * time.Millisecond) // the client has the first part and waits for the rest
		expire()
		<-r.Context().Done()
		w.Write([]byte(", and the end"))
	}))
	c, _, sleeps := wiredWith(t, srv, true, 20*time.Millisecond, "example.com")
	reply, err := c.Get(ctx, "https://example.com/", nil, 1000)
	if reply != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, %v; want DeadlineExceeded and no reply", reply, err)
	}
	if hits.Load() != 1 || len(*sleeps) != 0 {
		t.Errorf("hits %d, pauses %v", hits.Load(), *sleeps)
	}
}

func TestACallersCancelInTheBodyIsNeverAWholeReply(t *testing.T) {
	// The same with a cancel, and a server that has nothing sent yet, which used to come back as an empty 200.
	for _, sendFirst := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if sendFirst {
				w.Write([]byte("first part"))
			}
			w.(http.Flusher).Flush()
			time.Sleep(30 * time.Millisecond)
			cancel()
			<-r.Context().Done()
			w.Write([]byte(" and the end"))
		}))
		c, _, _ := wiredWith(t, srv, true, 20*time.Millisecond, "example.com")
		reply, err := c.Get(ctx, "https://example.com/", nil, 1000)
		if reply != nil || !errors.Is(err, context.Canceled) {
			t.Errorf("sendFirst=%v: got %v, %v", sendFirst, reply, err)
		}
	}
}

func TestACancelWhileWaitingStopsTheTries(t *testing.T) {
	var hits atomic.Int32
	srv, _ := tlsServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(503)
	}))
	// The real Sleep, as the default client has it: cancelling the context must end the wait of one second at once.
	c, _, _ := wired(t, srv, true, "example.com")
	c.UnsafeWireForTestsOnly(safehttp.Wiring{Sleep: func(ctx context.Context, d time.Duration) error {
		return safehttp.New(nil).Sleep(ctx, time.Hour)
	}})
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		for hits.Load() < 1 {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(30 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := c.Get(ctx, "https://example.com/", nil, 100)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("waited %v after the cancel", time.Since(start))
	}
	if hits.Load() != 1 {
		t.Errorf("%d tries", hits.Load())
	}
}

func TestTheConnectionLayerChecksTheHostToo(t *testing.T) {
	c := safehttp.New([]string{"api.example.org"})
	var dialed atomic.Int32
	c.UnsafeWireForTestsOnly(safehttp.Wiring{Dial: func(context.Context, string, string) (net.Conn, error) {
		dialed.Add(1)
		return nil, errors.New("closed")
	}})
	for _, a := range []string{
		"evil.example:443", "www.api.example.org:443", "api.example.org:80", "api.example.org:8443", "api.example.org",
		"api.example.org.:443", "127.0.0.1:443", ":443", "",
	} {
		if conn, err := safehttp.DialChecked(c, t.Context(), "tcp", a); conn != nil || !errors.Is(err, safehttp.ErrHost) {
			t.Errorf("%q: %v", a, err)
		}
	}
	if dialed.Load() != 0 {
		t.Errorf("%d connections were tried", dialed.Load())
	}
	if _, err := safehttp.DialChecked(c, t.Context(), "tcp", "API.example.org:443"); errors.Is(err, safehttp.ErrHost) || dialed.Load() != 1 {
		t.Errorf("a listed name was refused: %v", err)
	}
}

func TestTheHookIsNotUsedOutsideTests(t *testing.T) {
	// The hook takes the address check away, so only test code may reach for it.
	const name = "UnsafeWireForTestsOnly"
	root := filepathFromHere(t, "../../../..")
	var found []string
	walkGoFiles(t, root, func(path string, text string) {
		if strings.HasSuffix(path, "_test.go") ||
			strings.HasSuffix(path, "/internal/safehttp/testhook.go") ||
			strings.Contains(path, "/internal/safehttp/safehttptest/") {
			return
		}
		if strings.Contains(text, name) {
			found = append(found, path)
		}
	})
	if len(found) != 0 {
		t.Errorf("%s is used by non-test files: %v", name, found)
	}
	// And it is defined where this test looks for it.
	var defs []string
	walkGoFiles(t, root, func(path, text string) {
		if strings.Contains(text, "func (c *Client) "+name) {
			defs = append(defs, path)
		}
	})
	if len(defs) != 1 || !strings.HasSuffix(defs[0], "/internal/safehttp/testhook.go") {
		t.Errorf("the hook is defined in %v, want only internal/safehttp/testhook.go", defs)
	}
}
