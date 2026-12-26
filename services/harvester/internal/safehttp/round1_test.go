package safehttp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

// raw answers with exactly these bytes and then closes the connection, whatever the server would have written itself.
func raw(answer string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		buf.WriteString(answer)
		buf.Flush()
		conn.Close()
	}
}

func TestAReplyWithoutAMarkedEndIsAnError(t *testing.T) {
	// No Content-Length, no chunks, no gzip: the only end is the end of the connection, and a broken connection looks the
	// same. A threat list that stops in the middle would let everything after the cut pass as clean.
	for name, answer := range map[string]string{
		"close-delimited http/1.1":    "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nline 1\nline 2\n",
		"http/1.0":                    "HTTP/1.0 200 OK\r\n\r\nline 1\nline 2\n",
		"close-delimited and empty":   "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
		"cut in the middle of a line": "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nline 1\nlin",
	} {
		t.Run(name, func(t *testing.T) {
			var n counter
			serveRaw := func(w http.ResponseWriter, r *http.Request) { n.hit(); raw(answer)(w, r) }
			c, clock := serve(t, serveRaw)
			for method, call := range map[string]func() (*safehttp.Reply, error){
				"get":  func() (*safehttp.Reply, error) { return c.Get(t.Context(), base+"/list.txt", nil, 1000) },
				"post": func() (*safehttp.Reply, error) { return c.Post(t.Context(), base+"/list", nil, []byte("q"), 1000) },
			} {
				n.n.Store(0)
				reply, err := call()
				if reply != nil || !errors.Is(err, safehttp.ErrNetwork) {
					t.Fatalf("%s: got %v, %v; want ErrNetwork and no reply", method, reply, err)
				}
				if !strings.Contains(err.Error(), "does not say where it ends") {
					t.Errorf("%s: %v", method, err)
				}
				if n.got() != 3 {
					t.Errorf("%s: %d tries, want 3", method, n.got())
				}
			}
			if got := clock.Slept(); len(got) != 4 {
				t.Errorf("pauses %v", got)
			}
		})
	}
}

func TestARepliesWithAMarkedEndPass(t *testing.T) {
	gz := gzipOf(t, []byte("zipped line\n"))
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		want string
	}{
		"content-length": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "6")
			io.WriteString(w, "hello\n")
		}, "hello\n"},
		"content-length zero": {func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Length", "0") }, ""},
		"no content":          {func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }, ""},
		"chunks": {func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "hello\n")
			w.(http.Flusher).Flush()
			io.WriteString(w, "again\n")
		}, "hello\nagain\n"},
		"gzip that ends the connection": {raw("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Encoding: gzip\r\n\r\n" + string(gz)), "zipped line\n"},
		"gzip with a length": {func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(gz)
		}, "zipped line\n"},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := serve(t, tc.h)
			reply, err := c.Get(t.Context(), base+"/", nil, 1000)
			if err != nil || string(reply.Body) != tc.want {
				t.Fatalf("got %q, %v", reply, err)
			}
		})
	}
}

func TestAGzipBodyThatEndsTheConnectionEarlyIsAnError(t *testing.T) {
	gz := gzipOf(t, bytes.Repeat([]byte("abc\n"), 10000))
	c, _ := serve(t, raw("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Encoding: gzip\r\n\r\n"+string(gz[:len(gz)/2])))
	reply, err := c.Get(t.Context(), base+"/", nil, 1<<20)
	if reply != nil || !errors.Is(err, safehttp.ErrNetwork) {
		t.Fatalf("got %v, %v", reply, err)
	}
}

func TestAnUnreadableRedirectIsOneRequestAndNoNetworkError(t *testing.T) {
	for _, loc := range []string{
		"/launch/100%-free", "/a%zz", "https://evil example/x", "https://api.example.org:99999999/x", "http://[::1/x",
		"%",
	} {
		t.Run(loc, func(t *testing.T) {
			var n counter
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
				n.hit()
				w.Header().Set("Location", loc+"SECRETLOCATION")
				w.WriteHeader(http.StatusFound)
			})
			reply, err := c.Get(t.Context(), base+"/exports/SECRETKEY", nil, 100)
			if reply != nil || !errors.Is(err, safehttp.ErrRedirect) || errors.Is(err, safehttp.ErrNetwork) {
				t.Fatalf("get: %v, %v; want ErrRedirect", reply, err)
			}
			assertClean(t, "get", err, secrets...)
			if n.got() != 1 {
				t.Errorf("get: %d requests, want 1", n.got())
			}
			n.n.Store(0)
			reply, err = c.Post(t.Context(), base+"/exports/SECRETKEY", nil, []byte("q"), 100)
			if reply != nil || errors.Is(err, safehttp.ErrNetwork) {
				t.Fatalf("post: %v, %v", reply, err)
			}
			wantStatus(t, err, 302)
			assertClean(t, "post", err, secrets...)
			if n.got() != 1 {
				t.Errorf("post: %d requests, want 1", n.got())
			}
			wantSleeps(t, clock)
		})
	}
}

func TestACancelDuringTheLastTryIsNotANetworkError(t *testing.T) {
	// Every other test of a cancel ends before the last try, where something else would catch it too.
	var n counter
	ctx, cancel := context.WithCancel(t.Context())
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		if n.got() < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		cancel()
		panic(http.ErrAbortHandler) // and the connection breaks, which on its own is a network error
	})
	reply, err := c.Get(ctx, base+"/", nil, 100)
	if reply != nil || !errors.Is(err, context.Canceled) || errors.Is(err, safehttp.ErrNetwork) {
		t.Fatalf("got %v, %v; want context.Canceled", reply, err)
	}
	if n.got() != 3 {
		t.Errorf("%d tries", n.got())
	}
	wantSleeps(t, clock, time.Second, 4*time.Second)
}

func TestStatusErrorSaysWhatRetryAfterAsked(t *testing.T) {
	start := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, header string
		code         int
		want         time.Duration
		tries        int
	}{
		{"github 403 is not tried again", "120", 403, 120 * time.Second, 1},
		{"404", "5", 404, 5 * time.Second, 1},
		{"not capped", "3600", 403, time.Hour, 1},
		{"not capped on a 429 either", "3600", 429, time.Hour, 3},
		{"zero", "0", 403, 0, 1},
		{"a date", start.Add(90 * time.Second).Format(http.TimeFormat), 403, 90 * time.Second, 1},
		{"a date in the past", start.Add(-time.Hour).Format(http.TimeFormat), 403, 0, 1},
		{"none", "", 403, 0, 1},
		{"unreadable", "soon", 403, 0, 1},
		{"negative", "-3", 403, 0, 1},
		{"a 3xx without a place", "30", 304, 30 * time.Second, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n counter
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
				n.hit()
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				w.WriteHeader(tc.code)
			})
			_, err := c.Get(t.Context(), base+"/", nil, 100)
			wantStatus(t, err, tc.code)
			var se *safehttp.StatusError
			errors.As(err, &se)
			if se.RetryAfter != tc.want {
				t.Errorf("RetryAfter %v, want %v", se.RetryAfter, tc.want)
			}
			var sv safehttp.StatusError
			errors.As(err, &sv)
			if sv.RetryAfter != tc.want {
				t.Errorf("the value inside has RetryAfter %v", sv.RetryAfter)
			}
			if n.got() != tc.tries {
				t.Errorf("%d tries, want %d", n.got(), tc.tries)
			}
			if tc.tries == 3 { // the pause is still no more than a minute
				wantSleeps(t, clock, time.Minute, time.Minute)
			} else {
				wantSleeps(t, clock)
			}
			if strings.Contains(err.Error(), tc.header) && tc.header != "" && len(tc.header) > 3 {
				t.Errorf("the header is in the text: %v", err)
			}
		})
	}
}

func TestStatusErrorOfAPostAlsoHasRetryAfter(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "77")
		w.WriteHeader(http.StatusForbidden)
	})
	_, err := c.Post(t.Context(), base+"/", nil, []byte("q"), 100)
	var se *safehttp.StatusError
	if !errors.As(err, &se) || se.RetryAfter != 77*time.Second {
		t.Fatalf("%v", err)
	}
}

func TestReplyNamesTheAddressItCameFrom(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			http.Redirect(w, r, "/mid?x=1", http.StatusMovedPermanently)
		case "/mid":
			http.Redirect(w, r, "https://API.example.org:443/", http.StatusFound) // a deleted page shows the home page
		default:
			io.WriteString(w, "home")
		}
	})
	for _, tc := range []struct{ url, want string }{
		{base + "/plain?a=b", base + "/plain?a=b"},
		{base + "/old", "https://API.example.org:443/"},
		{base + "/mid", "https://API.example.org:443/"},
	} {
		reply, err := c.Get(t.Context(), tc.url, nil, 100)
		if err != nil {
			t.Fatal(err)
		}
		if reply.URL != tc.want {
			t.Errorf("%s: URL %q, want %q", tc.url, reply.URL, tc.want)
		}
	}
	reply, err := c.Post(t.Context(), base+"/search?q=1", nil, []byte("x"), 100)
	if err != nil || reply.URL != base+"/search?q=1" {
		t.Errorf("post: %v, %v", reply, err)
	}
}

func TestAnEmptyGzipReplyWithoutAMarkedEndIsAnError(t *testing.T) {
	// Go's gzip reader takes a stream that ends before its first byte for a clean end, and still says it unpacked. No
	// gzip stream began, so nothing marks the end. A real stream that holds nothing looks the same from here, and no
	// source answers with an empty body, so both are refused.
	empty := gzipOf(t, nil)
	for name, answer := range map[string]string{
		"gzip header and nothing else":          "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Encoding: gzip\r\n\r\n",
		"http/1.0 gzip and nothing else":        "HTTP/1.0 200 OK\r\nContent-Encoding: gzip\r\n\r\n",
		"gzip stream of nothing, ends the line": "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Encoding: gzip\r\n\r\n" + string(empty),
		"gzip stream of nothing, with a length": "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: " + strconv.Itoa(len(empty)) + "\r\n\r\n" + string(empty),
	} {
		t.Run(name, func(t *testing.T) {
			var n counter
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) { n.hit(); raw(answer)(w, r) })
			reply, err := c.Get(t.Context(), base+"/list.txt", nil, 1000)
			if reply != nil || !errors.Is(err, safehttp.ErrNetwork) || !strings.Contains(err.Error(), "does not say where it ends") {
				t.Fatalf("got %v, %v; want ErrNetwork and no reply", reply, err)
			}
			if n.got() != 3 {
				t.Errorf("%d tries, want 3", n.got())
			}
			wantSleeps(t, clock, time.Second, 4*time.Second)
		})
	}
}

func TestEmptyRepliesThatMarkTheirEndStillPass(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"content-length 0": func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Length", "0") },
		"chunked and empty": func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
		},
		"no content":                  func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) },
		"gzip, chunked, empty stream": raw("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n" + fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(gzipOf(t, nil)), gzipOf(t, nil))),
		"gzip, chunked, no bytes":     raw("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
		"gzip with content-length 0":  raw("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := serve(t, h)
			reply, err := c.Get(t.Context(), base+"/", nil, 1000)
			if err != nil || len(reply.Body) != 0 {
				t.Fatalf("got %v, %v", reply, err)
			}
		})
	}
}
