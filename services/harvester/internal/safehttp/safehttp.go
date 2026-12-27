// Package safehttp is the only code of the harvester that opens a connection, and it can only reach hosts that were
// listed when the client was made.
//
// Two things make it more than a helper. Listings come from strangers, so neither a listing nor a redirect may steer
// the client to another host or into a private network. And one threat list puts the secret key of the job into the
// address while the logs of the job are public, so no error may show an address, a header or a body.
package safehttp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	userAgent    = "similaire-harvester"
	maxTries     = 3
	maxRedirects = 3
	// maxWait is the longest pause between two tries, also when a server asks for more.
	maxWait = 60 * time.Second

	// The times are separate because they fail separately: a dead host shows at once, a slow API shows in the first
	// byte, and an 80 MB index on a slow day needs minutes for the rest.
	connectTimeout = 10 * time.Second
	answerTimeout  = 60 * time.Second
	replyTimeout   = 10 * time.Minute
)

// backoff is the pause after the first and after the second try, when the server did not say.
var backoff = [maxTries - 1]time.Duration{time.Second, 4 * time.Second}

// Client gets pages from the hosts it was made for and from no one else. It is safe for use by many goroutines.
type Client struct {
	allowed      map[string]bool
	dialer       *net.Dialer
	dialRaw      func(ctx context.Context, network, address string) (net.Conn, error)
	transport    *http.Transport
	replyTimeout time.Duration
	now          func() time.Time
	sleep        func(ctx context.Context, d time.Duration) error
}

// Reply is the answer of a server with a status 2xx.
type Reply struct {
	Body   []byte
	Header http.Header
	// URL is the address the body came from, after the redirects on the same host. A launch site may send a deleted
	// page to its home page, and this is how a caller sees it. It can hold a secret, such as a key in the path: never print it.
	URL string
}

// New makes a client that reaches hosts, compared in lower case and exactly, so a host never covers its subdomains.
// Only HTTPS on port 443 is used.
func New(hosts []string) *Client {
	c := &Client{allowed: make(map[string]bool, len(hosts)), replyTimeout: replyTimeout, now: time.Now}
	for _, h := range hosts {
		if h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]")); h != "" {
			c.allowed[h] = true
		}
	}
	c.dialer = &net.Dialer{Timeout: connectTimeout, KeepAlive: 30 * time.Second, Control: checkConnection}
	c.dialRaw = c.dialer.DialContext
	c.transport = &http.Transport{
		// No proxy from the environment: the address check would then see the proxy, not the host.
		Proxy:                  nil,
		DialContext:            c.dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    connectTimeout,
		ResponseHeaderTimeout:  answerTimeout,
		MaxResponseHeaderBytes: 256 << 10,
		MaxIdleConnsPerHost:    8,
		IdleConnTimeout:        90 * time.Second,
		// Compression stays on: Go then unpacks gzip itself, and the size limit counts what comes out.
	}
	// There is no http.Client: it reads Location itself and follows it, and it fails before this package sees an
	// address it can not read. Redirects are followed by hand, where each one is checked, and there are no cookies.
	return c
}

// Get returns the body of the page at url. The body is at most maxBytes after unpacking, or the error is ErrTooLarge.
// A redirect is followed only to the same host, at most three times. header is sent with every request.
//
// Server errors, 429 and network errors are tried up to three times in all. Every other error is final. Errors name the
// host and nothing of the address.
func (c *Client) Get(ctx context.Context, url string, header map[string]string, maxBytes int64) (*Reply, error) {
	return c.do(ctx, http.MethodGet, url, header, nil, maxBytes, 0)
}

// GetPaced is Get for a host that is asked slowly: no wait between two tries is shorter than minWait, also when the server
// sent no Retry-After or a shorter one. A server that is struggling gets one query a minute and not three in five seconds.
// The wait is at most the longer of maxWait and minWait.
func (c *Client) GetPaced(ctx context.Context, url string, header map[string]string, maxBytes int64, minWait time.Duration) (*Reply, error) {
	return c.do(ctx, http.MethodGet, url, header, nil, maxBytes, minWait)
}

// Post is Get with a body. The only caller uses it for reads, so it is tried again the same way. It follows no redirect:
// any 3xx answer is a *StatusError.
func (c *Client) Post(ctx context.Context, url string, header map[string]string, body []byte, maxBytes int64) (*Reply, error) {
	return c.do(ctx, http.MethodPost, url, header, body, maxBytes, 0)
}

// Now is the time of the client. Pauses and Retry-After dates use it, so tests can use a fake clock.
func (c *Client) Now() time.Time { return c.now() }

// Sleep waits for d, or until ctx is over and then returns its error. The client waits between tries with it.
func (c *Client) Sleep(ctx context.Context, d time.Duration) error {
	if c.sleep != nil {
		return c.sleep(ctx, d)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (c *Client) isAllowed(host string) bool { return c.allowed[strings.ToLower(host)] }

// dial is where every connection starts. The request has been checked before, and this checks it again, so a mistake
// above can not open a connection to another host or port.
func (c *Client) dial(ctx context.Context, network, address string) (net.Conn, error) {
	h, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" || !c.isAllowed(h) {
		return nil, ErrHost
	}
	return c.dialRaw(ctx, network, address)
}

// result is the outcome of one try.
type result struct {
	reply *Reply
	err   error
	retry bool
	wait  time.Duration // the server's Retry-After, or -1
}

func (c *Client) do(ctx context.Context, method, raw string, header map[string]string, body []byte, maxBytes int64, minWait time.Duration) (*Reply, error) {
	u, h, err := c.prepare(raw, header)
	if err != nil {
		return nil, err
	}
	host := cleanHost(u.Hostname())
	var res result
	for try := 0; try < maxTries; try++ {
		res = c.attempt(ctx, method, u, h, body, maxBytes)
		if res.err == nil {
			return res.reply, nil
		}
		if !res.retry || try == maxTries-1 {
			break
		}
		wait := backoff[try]
		if res.wait >= 0 {
			wait = res.wait
		}
		wait = max(wait, minWait)
		if err := ctx.Err(); err != nil {
			return nil, ctxError(host, err)
		}
		if err := c.Sleep(ctx, min(wait, max(maxWait, minWait))); err != nil {
			if cerr := ctx.Err(); cerr != nil {
				return nil, ctxError(host, cerr)
			}
			return nil, &opError{host: host, msg: "the wait between two tries was interrupted"}
		}
	}
	return nil, res.err
}

// prepare checks the address and the headers before anything is sent.
func (c *Client) prepare(raw string, header map[string]string) (*url.URL, http.Header, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, refuse("", ErrBadRequest, "the address can not be read")
	}
	host := cleanHost(u.Hostname())
	switch {
	case u.Scheme != "https":
		return nil, nil, refuse(host, ErrNotHTTPS, "")
	case u.User != nil:
		return nil, nil, refuse(host, ErrBadRequest, "there is a login in the address")
	case u.Opaque != "" || u.Hostname() == "":
		return nil, nil, refuse(host, ErrBadRequest, "there is no host in the address")
	case u.Port() != "" && u.Port() != "443":
		return nil, nil, refuse(host, ErrHost, "only port 443 is used")
	case !c.isAllowed(u.Hostname()):
		return nil, nil, refuse(host, ErrHost, "")
	}
	h := make(http.Header, len(header)+1)
	for k, v := range header {
		if !validHeaderName(k) || !validHeaderValue(v) {
			return nil, nil, refuse(host, ErrBadRequest, "a header is not valid")
		}
		switch k = http.CanonicalHeaderKey(k); k {
		case "User-Agent", "Accept-Encoding", "Host", "Content-Length", "Transfer-Encoding", "Connection":
			// The client decides these. Accept-Encoding in particular: only the gzip that Go unpacks is counted.
		default:
			h.Set(k, v)
		}
	}
	h.Set("User-Agent", userAgent)
	return u, h, nil
}

func validHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", ch) >= 0) {
			return false
		}
	}
	return true
}

func validHeaderValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if ch := s[i]; ch < ' ' && ch != '\t' || ch == 0x7f {
			return false
		}
	}
	return true
}

// attempt is one try: the request, the redirects it leads to, and the body, all within the time of one try.
func (c *Client) attempt(ctx context.Context, method string, u *url.URL, h http.Header, body []byte, maxBytes int64) result {
	tctx, cancel := context.WithTimeout(ctx, c.replyTimeout)
	defer cancel()
	cur := u
	for followed := 0; ; followed++ {
		host := cleanHost(cur.Hostname())
		resp, err := c.send(tctx, method, cur, h, body)
		if err != nil {
			return c.fail(ctx, tctx, host, err)
		}
		code := resp.StatusCode
		if method == http.MethodGet && isRedirect(code) {
			if loc := resp.Header.Get("Location"); loc != "" {
				resp.Body.Close()
				if followed == maxRedirects {
					return result{err: refuse(host, ErrTooManyRedirects, "")}
				}
				next, err := follow(cur, loc)
				if err != nil {
					return result{err: err}
				}
				cur = next
				continue
			}
		}
		switch {
		case code >= 200 && code < 300:
			return c.read(ctx, tctx, host, cur, resp, maxBytes)
		default:
			resp.Body.Close()
			d, asked := retryAfter(resp.Header.Get("Retry-After"), c.Now())
			res := result{err: newStatusError(host, code, d), wait: -1}
			if code == http.StatusTooManyRequests || code >= 500 && code < 600 {
				res.retry = true
				if asked {
					res.wait = d
				}
			}
			return res
		}
	}
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

func (c *Client) send(ctx context.Context, method string, u *url.URL, h http.Header, body []byte) (*http.Response, error) {
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), r)
	if err != nil {
		return nil, ErrBadRequest
	}
	// The request is built again from the text of the address. It must still be the host that was checked.
	if req.URL.Scheme != "https" || req.URL.Hostname() != u.Hostname() || req.URL.User != nil {
		return nil, ErrBadRequest
	}
	req.Header = h.Clone()
	return c.transport.RoundTrip(req)
}

// follow checks the address a redirect points to, relative to the one it came from.
func follow(cur *url.URL, location string) (*url.URL, error) {
	host := cleanHost(cur.Hostname())
	next, err := cur.Parse(location)
	switch {
	case err != nil || next.Opaque != "":
		return nil, refuse(host, ErrRedirect, "the new address can not be read")
	case next.Scheme != "https":
		return nil, refuse(host, ErrRedirect, "the new address is not https")
	case next.User != nil:
		return nil, refuse(host, ErrRedirect, "the new address has a login")
	case !strings.EqualFold(next.Hostname(), cur.Hostname()):
		return nil, refuse(host, ErrRedirect, "the new address is another host")
	case next.Port() != "" && next.Port() != "443":
		return nil, refuse(host, ErrRedirect, "the new address is another port")
	}
	return next, nil
}

// read takes the body of a 2xx answer, within the size limit and the time of the try. A reply is whole only when its
// end is marked: a Content-Length that was met, chunks that ended, or a gzip stream that ended. A body that ends early,
// or that has no marked end, is an error and never a smaller answer.
func (c *Client) read(ctx, tctx context.Context, host string, cur *url.URL, resp *http.Response, maxBytes int64) result {
	defer resp.Body.Close()
	// ContentLength is -1 when Go unpacked the body, so this only ever sees the real size of a plain body.
	if resp.ContentLength > maxBytes {
		return result{err: refuse(host, ErrTooLarge, "")}
	}
	if resp.ContentLength < 0 && !resp.Uncompressed && len(resp.TransferEncoding) == 0 {
		// The reply ends where the connection ends, and a connection that breaks looks the same.
		return result{err: refuse(host, ErrNetwork, "the reply does not say where it ends"), retry: true, wait: -1}
	}
	limit := maxBytes
	if limit < math.MaxInt64 {
		limit++ // one more byte than allowed tells a body of exactly the limit from one that is over it
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err == nil {
		// When the time is up in the middle of a body, Go closes the connection a moment later, and a server that ends
		// its answer when the client goes can get the end in first. What was read then looks whole, and is not.
		err = tctx.Err()
	}
	if err != nil {
		return c.fail(ctx, tctx, host, err)
	}
	if len(b) == 0 && resp.Uncompressed && len(resp.TransferEncoding) == 0 {
		// Go's gzip reader takes a stream that ends before its first byte for a clean end, so Uncompressed says nothing
		// here: no gzip stream may have begun. A real stream that holds nothing looks the same, and no source sends one.
		return result{err: refuse(host, ErrNetwork, "the reply does not say where it ends"), retry: true, wait: -1}
	}
	if int64(len(b)) > maxBytes {
		return result{err: refuse(host, ErrTooLarge, "")}
	}
	return result{reply: &Reply{Body: b, Header: resp.Header.Clone(), URL: cur.String()}}
}

// fail turns an error of net/http, which may hold the whole address, into one that holds only the host. What it keeps
// of the original is its kind.
func (c *Client) fail(ctx, tctx context.Context, host string, err error) result {
	switch {
	case ctx.Err() != nil:
		// The caller's context is over: no try is made again.
		return result{err: ctxError(host, ctx.Err())}
	case errors.Is(err, ErrPrivateAddress):
		return result{err: refuse(host, ErrPrivateAddress, "")}
	case errors.Is(err, ErrHost):
		return result{err: refuse(host, ErrHost, "")}
	case errors.Is(err, ErrBadRequest):
		return result{err: refuse(host, ErrBadRequest, "")}
	case isCertificateError(err):
		// Trying again would only get the same certificate.
		return result{err: refuse(host, ErrCertificate, "")}
	}
	detail := "the connection failed"
	var dns *net.DNSError
	var nerr net.Error
	switch {
	case errors.As(err, &dns):
		detail = "the name could not be resolved"
	case tctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &nerr) && nerr.Timeout():
		detail = "timed out"
	case errors.Is(err, io.ErrUnexpectedEOF):
		detail = "the reply was cut off"
	}
	return result{err: refuse(host, ErrNetwork, detail), retry: true, wait: -1}
}

// retryAfter reads a Retry-After header, which is a number of seconds or an HTTP date, and says whether it held one.
// What it returns is what the server asked for, not capped: the pause between tries is capped where it is made.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	switch {
	case err == nil:
		return time.Duration(min(n, uint64(math.MaxInt64/int64(time.Second)))) * time.Second, true
	case errors.Is(err, strconv.ErrRange):
		return time.Duration(math.MaxInt64), true
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0), true
	}
	return 0, false
}
