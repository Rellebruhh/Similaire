package safehttp_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// The key of a threat list sits in the path, and the logs of the job are public.
const (
	keyPath = "/exports/SECRETKEY/recent.csv"
	query   = "?token=SECRETQUERY&mode="
)

var secrets = []string{"SECRETKEY", "SECRETQUERY", "SECRETHEADER", "SECRETBODY", "SECRETSETCOOKIE", "SECRETLOCATION", "/exports", "recent.csv"}

// failures runs every way a request can fail against a path that holds a key and returns the error of each.
func failures(t *testing.T, path string) map[string]error {
	t.Helper()
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Secret", "SECRETHEADER")
		w.Header().Add("Set-Cookie", "k=SECRETSETCOOKIE")
		switch r.URL.Query().Get("mode") {
		case "500":
			w.WriteHeader(500)
			io.WriteString(w, "SECRETBODY")
		case "404":
			w.WriteHeader(404)
			io.WriteString(w, "SECRETBODY")
		case "429":
			w.Header().Set("Retry-After", "SECRETHEADER")
			w.WriteHeader(429)
		case "big":
			io.WriteString(w, strings.Repeat("SECRETBODY", 100))
		case "cut":
			w.Header().Set("Content-Length", "1000")
			io.WriteString(w, "SECRETBODY")
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		case "abort":
			panic(http.ErrAbortHandler)
		case "other-host":
			http.Redirect(w, r, "https://evil.example"+path+"?"+r.URL.RawQuery+"SECRETLOCATION", 302)
		case "http":
			http.Redirect(w, r, "http://api.example.org"+path+"SECRETLOCATION", 302)
		case "loop":
			http.Redirect(w, r, r.URL.RequestURI(), 302)
		case "post-redirect":
			http.Redirect(w, r, "/SECRETLOCATION", 307)
		case "stall":
			<-r.Context().Done()
		}
	})
	hdr := map[string]string{"Authorization": "Bearer SECRETHEADER"}
	u := func(mode string) string { return base + path + query + mode }
	out := map[string]error{}
	get := func(name, url string, limit int64) {
		_, out[name] = c.Get(t.Context(), url, hdr, limit)
	}
	get("500", u("500"), 1000)
	get("404", u("404"), 1000)
	get("429", u("429"), 1000)
	get("too large", u("big"), 100)
	get("cut off", u("cut"), 10000)
	get("connection closed", u("abort"), 1000)
	get("redirect to another host", u("other-host"), 1000)
	get("redirect to http", u("http"), 1000)
	get("redirect loop", u("loop"), 1000)
	get("unlisted host", "https://evil.example"+path+query, 1000)
	get("plain http", "http://api.example.org"+path+query, 1000)
	get("other port", "https://api.example.org:8443"+path+query, 1000)
	get("login in the address", "https://user:SECRETKEY@api.example.org"+path+query, 1000)
	get("broken address", "https://api.example.org"+path+"\x7f"+query, 1000)
	get("no host", "https:///"+path+query, 1000)
	_, out["post redirect"] = c.Post(t.Context(), u("post-redirect"), hdr, []byte("SECRETBODY"), 1000)
	_, out["post unlisted host"] = c.Post(t.Context(), "https://evil.example"+path, hdr, []byte("SECRETBODY"), 1000)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, out["cancelled"] = c.Get(ctx, u("500"), hdr, 1000)
	ctx, cancel = context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	_, out["caller deadline"] = c.Get(ctx, u("stall"), hdr, 1000)

	for name, err := range out {
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
	return out
}

func TestErrorsNeverShowTheAddress(t *testing.T) {
	for name, err := range failures(t, keyPath) {
		assertClean(t, name, err, secrets...)
		if strings.Contains(err.Error(), "SECRETKEY") {
			t.Errorf("%s leaks the key: %v", name, err)
		}
	}
}

func TestErrorsNameTheHost(t *testing.T) {
	for name, err := range failures(t, keyPath) {
		msg := err.Error()
		if name == "broken address" || name == "no host" {
			continue // there is no host to name
		}
		if !strings.Contains(msg, "example") || strings.ContainsAny(msg, "?#") {
			t.Errorf("%s: %q should name the host and nothing of the address", name, msg)
		}
		if len(msg) > 300 {
			t.Errorf("%s: %d characters", name, len(msg))
		}
	}
}

func TestEveryFailureKeepsItsKind(t *testing.T) {
	f := failures(t, keyPath)
	for name, want := range map[string]error{
		"unlisted host":            safehttp.ErrHost,
		"post unlisted host":       safehttp.ErrHost,
		"other port":               safehttp.ErrHost,
		"plain http":               safehttp.ErrNotHTTPS,
		"login in the address":     safehttp.ErrBadRequest,
		"broken address":           safehttp.ErrBadRequest,
		"no host":                  safehttp.ErrBadRequest,
		"redirect to another host": safehttp.ErrRedirect,
		"redirect to http":         safehttp.ErrRedirect,
		"redirect loop":            safehttp.ErrTooManyRedirects,
		"too large":                safehttp.ErrTooLarge,
		"cut off":                  safehttp.ErrNetwork,
		"connection closed":        safehttp.ErrNetwork,
		"cancelled":                context.Canceled,
		"caller deadline":          context.DeadlineExceeded,
	} {
		if !errors.Is(f[name], want) {
			t.Errorf("%s: %v is not %v", name, f[name], want)
		}
	}
	for name, code := range map[string]int{"500": 500, "404": 404, "429": 429, "post redirect": 307} {
		wantStatus(t, f[name], code)
	}
}

func TestAnythingBelowCannotSmuggleTheAddressIn(t *testing.T) {
	// Whatever the connection layer says goes into no message, because Go's own errors hold the whole address.
	hostile := []error{
		errors.New("dial tcp: lookup " + keyPath + ": no such host"),
		&net.DNSError{Err: "no such host", Name: "SECRETKEY.example", IsNotFound: true},
		&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("SECRETKEY")},
		errors.Join(errors.New("SECRETKEY"), errors.New("SECRETBODY")),
		context.DeadlineExceeded,
	}
	for i, dialErr := range hostile {
		c := safehttp.New([]string{host})
		var clockSleeps int
		c.UnsafeWireForTestsOnly(safehttp.Wiring{
			Dial: func(context.Context, string, string) (net.Conn, error) { return nil, dialErr },
			Sleep: func(context.Context, time.Duration) error {
				clockSleeps++
				return nil
			},
		})
		_, err := c.Get(t.Context(), base+keyPath, map[string]string{"X": "SECRETHEADER"}, 100)
		assertClean(t, "hostile dial error "+string(rune('a'+i)), err, secrets...)
		if err != nil && !errors.Is(err, safehttp.ErrNetwork) {
			t.Errorf("hostile dial error %d: %v", i, err)
		}
		if clockSleeps != 2 {
			t.Errorf("hostile dial error %d: %d pauses, want 2", i, clockSleeps)
		}
	}
}
