package safehttp

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The errors of this package never hold the address, a header or a body, neither in their text nor in a field, and
// they never wrap an error of net/http, because those hold the whole address (url.Error does, and some print it).
// URLhaus puts its key in the path and the logs of the job are public. What is left is the name of the host, a fixed
// sentence and one of the values below, so errors.Is works and nothing else comes through.
var (
	ErrHost             = errors.New("host is not on the allowed list")
	ErrTooLarge         = errors.New("response is larger than allowed")
	ErrNotHTTPS         = errors.New("address is not https")
	ErrBadRequest       = errors.New("request is not valid")
	ErrRedirect         = errors.New("redirect is not allowed")
	ErrTooManyRedirects = errors.New("too many redirects")
	ErrPrivateAddress   = errors.New("host is at an address that is not public")
	ErrCertificate      = errors.New("certificate of the host is not valid")
	// ErrNetwork covers everything the network does to a request: no answer in time, no connection, a name that does
	// not resolve, a reply that was cut off. It is the only kind that is tried again besides some statuses.
	ErrNetwork = errors.New("no answer from the host")
)

// StatusError is a server that answered with a status other than 2xx. The body of that answer is thrown away.
//
// The error returned holds a *StatusError whose Unwrap gives the StatusError itself, so errors.As finds either one.
type StatusError struct {
	Host string
	Code int
	// RetryAfter is what the Retry-After header asked for, not capped, and 0 when there was none or it could not be
	// read. GitHub sends it with a 403, which this client does not try again.
	RetryAfter time.Duration
}

func (e StatusError) Error() string {
	return "safehttp: " + e.Host + ": the server answered " + strconv.Itoa(e.Code)
}

func (e *StatusError) Unwrap() error { return *e }

func newStatusError(host string, code int, retryAfter time.Duration) error {
	return &StatusError{Host: host, Code: code, RetryAfter: retryAfter}
}

// opError is every other error of this package.
type opError struct {
	host string
	msg  string
	err  error
}

func (e *opError) Error() string {
	if e.host == "" {
		return "safehttp: " + e.msg
	}
	return "safehttp: " + e.host + ": " + e.msg
}

func (e *opError) Unwrap() error { return e.err }

// refuse builds an error of one of the kinds above. detail is a fixed sentence, never taken from the request.
func refuse(host string, kind error, detail string) error {
	msg := kind.Error()
	if detail != "" {
		msg += ": " + detail
	}
	return &opError{host: host, msg: msg, err: kind}
}

// ctxError reports that the caller's context ended. err is that context's own error, which holds nothing.
func ctxError(host string, err error) error {
	return &opError{host: host, msg: err.Error(), err: err}
}

// cleanHost makes a host name fit for a log. url.Parse has already limited what can be in one, but the name comes from
// a stranger, so it is cut and anything unusual becomes an underscore.
func cleanHost(h string) string {
	h = strings.ToLower(h)
	if len(h) > 80 {
		h = h[:80]
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == ':', r == '_':
			return r
		}
		return '_'
	}, h)
}

func isCertificateError(err error) bool {
	var verify *tls.CertificateVerificationError
	var host x509.HostnameError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var roots x509.SystemRootsError
	return errors.As(err, &verify) || errors.As(err, &host) || errors.As(err, &authority) ||
		errors.As(err, &invalid) || errors.As(err, &roots)
}
