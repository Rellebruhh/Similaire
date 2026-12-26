package safehttp_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

func TestGetReturnsBodyAndHeader(t *testing.T) {
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Answer", "42")
		fmt.Fprintf(w, "%s %s %s tls=%t", r.Method, r.Host, r.URL.RequestURI(), r.TLS != nil)
	})
	reply, err := c.Get(t.Context(), base+"/a/b?c=d", nil, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(reply.Body), "GET api.example.org /a/b?c=d tls=true"; got != want {
		t.Errorf("body %q, want %q", got, want)
	}
	if reply.Header.Get("X-Answer") != "42" {
		t.Errorf("header lost: %v", reply.Header)
	}
	wantSleeps(t, clock)
}

func TestSendsItsOwnUserAgentAndTheCallersHeaders(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"ua": r.UserAgent(), "ae": r.Header.Get("Accept-Encoding"), "x": r.Header.Get("X-Test"),
			"auth": r.Header.Get("Authorization"),
		})
	})
	reply, err := c.Get(t.Context(), base+"/", map[string]string{
		"x-test": "1", "Authorization": "Bearer abc", "User-Agent": "something-else", "Accept-Encoding": "br",
	}, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(reply.Body, &got); err != nil {
		t.Fatal(err)
	}
	if got["ua"] != "similaire-harvester" {
		t.Errorf("user agent %q", got["ua"])
	}
	if got["ae"] != "gzip" {
		t.Errorf("accept-encoding %q: the client decides this one, or the size limit could be walked around", got["ae"])
	}
	if got["x"] != "1" || got["auth"] != "Bearer abc" {
		t.Errorf("caller headers lost: %v", got)
	}
}

func TestRefusesBadHeaders(t *testing.T) {
	var n counter
	c, clock := serve(t, func(http.ResponseWriter, *http.Request) { n.hit() })
	for name, h := range map[string]map[string]string{
		"new line in a value": {"X-A": "a\r\nX-B: b"},
		"new line in a name":  {"X-A\r\nX-B": "a"},
		"space in a name":     {"X A": "a"},
		"empty name":          {"": "a"},
		"control character":   {"X-A": "a\x00b"},
	} {
		_, err := c.Get(t.Context(), base+"/", h, 100)
		if !errors.Is(err, safehttp.ErrBadRequest) {
			t.Errorf("%s: got %v, want ErrBadRequest", name, err)
		}
	}
	if n.got() != 0 {
		t.Errorf("%d requests went out", n.got())
	}
	wantSleeps(t, clock)
}

func TestRefusesUnlistedHost(t *testing.T) {
	var n counter
	c, clock := serve(t, func(http.ResponseWriter, *http.Request) { n.hit() }, host)
	for _, tc := range []struct {
		name, url string
		want      error
	}{
		{"another host", "https://evil.example/x", safehttp.ErrHost},
		{"subdomain of a listed host", "https://www.api.example.org/", safehttp.ErrHost},
		{"parent of a listed host", "https://example.org/", safehttp.ErrHost},
		{"listed name as a prefix", "https://api.example.org.evil.example/", safehttp.ErrHost},
		{"listed name as a suffix", "https://evilapi.example.org/", safehttp.ErrHost},
		{"trailing dot", "https://api.example.org./", safehttp.ErrHost},
		{"other port", "https://api.example.org:8443/", safehttp.ErrHost},
		{"port 80", "https://api.example.org:80/", safehttp.ErrHost},
		{"port 4430", "https://api.example.org:4430/", safehttp.ErrHost},
		{"ip address", "https://127.0.0.1/", safehttp.ErrHost},
		{"ipv6 address", "https://[::1]/", safehttp.ErrHost},
		{"listed host only in the path", "https://evil.example/api.example.org/", safehttp.ErrHost},
		{"listed host only in the query", "https://evil.example/?u=https://api.example.org/", safehttp.ErrHost},
		{"wide letters", "https://ａpi.example.org/", safehttp.ErrHost},
		{"password", "https://user:secret@api.example.org/", safehttp.ErrBadRequest},
		{"user name only", "https://user@api.example.org/", safehttp.ErrBadRequest},
		{"empty password", "https://user:@api.example.org/", safehttp.ErrBadRequest},
		{"listed host as the login of another", "https://api.example.org@evil.example/", safehttp.ErrBadRequest},
		{"plain http", "http://api.example.org/", safehttp.ErrNotHTTPS},
		{"no scheme", "api.example.org/x", safehttp.ErrNotHTTPS},
		{"scheme-relative", "//api.example.org/x", safehttp.ErrNotHTTPS},
		{"ftp", "ftp://api.example.org/", safehttp.ErrNotHTTPS},
		{"empty address", "", safehttp.ErrNotHTTPS},
		{"no host", "https:///x", safehttp.ErrBadRequest},
		{"opaque", "https:api.example.org", safehttp.ErrBadRequest},
		{"space in the host", "https://api.example.org /", safehttp.ErrBadRequest},
		{"backslash trick", "https://evil.example\\@api.example.org/", safehttp.ErrBadRequest},
		{"control character", "https://api.example.org/\x7f", safehttp.ErrBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply, err := c.Get(t.Context(), tc.url, nil, 100)
			if reply != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %v, %v; want %v", reply, err, tc.want)
			}
			if _, err := c.Post(t.Context(), tc.url, nil, []byte("x"), 100); !errors.Is(err, tc.want) {
				t.Fatalf("Post: got %v, want %v", err, tc.want)
			}
		})
	}
	if n.got() != 0 {
		t.Errorf("%d requests reached the handler", n.got())
	}
	wantSleeps(t, clock)
}

func TestListedHostIsComparedInLowerCaseAndOnPort443(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, r.URL.Path) }, "API.Example.ORG")
	for _, u := range []string{
		"https://api.example.org/a", "https://API.EXAMPLE.ORG/a", "https://Api.Example.Org:443/a", "https://api.example.org:/a",
	} {
		reply, err := c.Get(t.Context(), u, nil, 100)
		if err != nil || string(reply.Body) != "/a" {
			t.Errorf("%s: %v, %v", u, reply, err)
		}
	}
}

func TestTwoListedHostsAreNotOne(t *testing.T) {
	seen := map[string]int{}
	var mu sync.Mutex
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Host]++
		mu.Unlock()
	}, "a.example.org", "b.example.org")
	for _, u := range []string{"https://a.example.org/", "https://b.example.org/"} {
		if _, err := c.Get(t.Context(), u, nil, 10); err != nil {
			t.Fatal(err)
		}
	}
	if seen["a.example.org"] != 1 || seen["b.example.org"] != 1 {
		t.Errorf("hosts seen: %v", seen)
	}
}

func TestRefusesRedirectToAnotherPlace(t *testing.T) {
	for _, tc := range []struct{ name, location string }{
		{"another listed host", "https://other.example.org/x"},
		{"another host", "https://evil.example/x"},
		{"subdomain", "https://www.api.example.org/x"},
		{"parent", "https://example.org/x"},
		{"trailing dot", "https://api.example.org./x"},
		{"https to http", "http://api.example.org/x"},
		{"other port", "https://api.example.org:8443/x"},
		{"scheme-relative host", "//other.example.org/x"},
		{"login", "https://user:pw@api.example.org/x"},
		{"ftp", "ftp://api.example.org/x"},
		{"host in the login", "https://api.example.org@evil.example/x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var n counter
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
				n.hit()
				if r.URL.Path == "/start" {
					http.Redirect(w, r, tc.location, http.StatusFound)
				}
			}, host, "other.example.org")
			reply, err := c.Get(t.Context(), base+"/start", nil, 100)
			if reply != nil || !errors.Is(err, safehttp.ErrRedirect) {
				t.Fatalf("got %v, %v; want ErrRedirect", reply, err)
			}
			if n.got() != 1 {
				t.Errorf("%d requests reached the handler, want only the first", n.got())
			}
			wantSleeps(t, clock)
		})
	}
}

func TestFollowsRedirectsOnTheSameHost(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/a":
					http.Redirect(w, r, "/b?x=1", code) // relative
				case "/b":
					http.Redirect(w, r, "https://API.example.org/c", code) // absolute, other case
				case "/c":
					http.Redirect(w, r, "https://api.example.org:443/d", code) // explicit port
				default:
					fmt.Fprintf(w, "%s|%s|%s", r.URL.Path, r.Header.Get("X-Test"), r.UserAgent())
				}
			})
			reply, err := c.Get(t.Context(), base+"/a", map[string]string{"X-Test": "kept"}, 100)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := string(reply.Body), "/d|kept|similaire-harvester"; got != want {
				t.Errorf("got %q, want %q: headers go along on the same host", got, want)
			}
		})
	}
}

func TestFourthRedirectIsAnError(t *testing.T) {
	var n counter
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		i, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/r"))
		if r.URL.Query().Get("end") != "" && i == 3 {
			io.WriteString(w, "arrived")
			return
		}
		http.Redirect(w, r, fmt.Sprintf("/r%d?%s", i+1, r.URL.RawQuery), http.StatusFound)
	})
	// r0 -> r1 -> r2 -> r3 are three redirects, and r3 answers.
	reply, err := c.Get(t.Context(), base+"/r0?end=1", nil, 100)
	if err != nil || string(reply.Body) != "arrived" {
		t.Fatalf("three redirects must work: %v, %v", reply, err)
	}
	n.n.Store(0)
	// r0 -> r1 -> r2 -> r3 -> r4: the fourth redirect is refused before r4 is asked for.
	reply, err = c.Get(t.Context(), base+"/r0", nil, 100)
	if reply != nil || !errors.Is(err, safehttp.ErrTooManyRedirects) {
		t.Fatalf("got %v, %v; want ErrTooManyRedirects", reply, err)
	}
	if n.got() != 4 {
		t.Errorf("%d requests, want 4", n.got())
	}
	wantSleeps(t, clock) // not retried
}

func TestRedirectLoopEnds(t *testing.T) {
	var n counter
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		http.Redirect(w, r, "/loop", http.StatusFound)
	})
	if _, err := c.Get(t.Context(), base+"/loop", nil, 100); !errors.Is(err, safehttp.ErrTooManyRedirects) {
		t.Fatal(err)
	}
	if n.got() != 4 {
		t.Errorf("%d requests, want 4", n.got())
	}
}

func TestRedirectsWithoutAPlaceToGoAreStatusErrors(t *testing.T) {
	for _, code := range []int{300, 301, 304} {
		c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
		_, err := c.Get(t.Context(), base+"/", nil, 100)
		wantStatus(t, err, code)
	}
}

func TestPostFollowsNoRedirect(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			var n counter
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
				n.hit()
				http.Redirect(w, r, "/elsewhere", code)
			})
			reply, err := c.Post(t.Context(), base+"/q", nil, []byte("body"), 100)
			if reply != nil {
				t.Fatalf("got a reply %v", reply)
			}
			wantStatus(t, err, code)
			if n.got() != 1 {
				t.Errorf("%d requests: the redirect was followed or the post repeated", n.got())
			}
			wantSleeps(t, clock)
		})
	}
}

func TestPostSendsItsBody(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s|%s|%s|%s|%d", r.Method, r.Header.Get("Content-Type"), r.UserAgent(), b, r.ContentLength)
	})
	reply, err := c.Post(t.Context(), base+"/search", map[string]string{"Content-Type": "application/json"}, []byte(`{"q":1}`), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(reply.Body), `POST|application/json|similaire-harvester|{"q":1}|7`; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestPostIsRetriedWithItsWholeBody(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		n := len(bodies)
		mu.Unlock()
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "ok")
	})
	reply, err := c.Post(t.Context(), base+"/", nil, []byte("payload"), 100)
	if err != nil || string(reply.Body) != "ok" {
		t.Fatalf("%v, %v", reply, err)
	}
	if strings.Join(bodies, ",") != "payload,payload,payload" {
		t.Errorf("bodies %q", bodies)
	}
	wantSleeps(t, clock, time.Second, 4*time.Second)
}

func TestStopsAtTheSizeLimit(t *testing.T) {
	const limit = 1000
	for _, mode := range []string{"length", "chunked"} {
		serveN := func(n int) *safehttp.Client {
			c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
				if mode == "length" {
					w.Header().Set("Content-Length", strconv.Itoa(n))
				}
				w.Write(bytes.Repeat([]byte("x"), n))
				if mode == "chunked" {
					w.(http.Flusher).Flush()
				}
			})
			return c
		}
		t.Run(mode+" at the limit", func(t *testing.T) {
			reply, err := serveN(limit).Get(t.Context(), base+"/", nil, limit)
			if err != nil || len(reply.Body) != limit {
				t.Fatalf("exactly the limit must pass: %v, %v", len(reply.Body), err)
			}
		})
		t.Run(mode+" one over", func(t *testing.T) {
			reply, err := serveN(limit+1).Get(t.Context(), base+"/", nil, limit)
			if reply != nil || !errors.Is(err, safehttp.ErrTooLarge) {
				t.Fatalf("got a cut-off body or the wrong error: %v, %v", reply, err)
			}
		})
		t.Run(mode+" much over", func(t *testing.T) {
			reply, err := serveN(100*limit).Get(t.Context(), base+"/", nil, limit)
			if reply != nil || !errors.Is(err, safehttp.ErrTooLarge) {
				t.Fatalf("got %v, %v", reply, err)
			}
		})
	}
}

func TestTooLargeIsNeverTriedAgain(t *testing.T) {
	for _, mode := range []string{"length", "chunked"} {
		var n counter
		c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
			n.hit()
			if mode == "length" {
				w.Header().Set("Content-Length", "500")
			}
			w.Write(bytes.Repeat([]byte("x"), 500))
			if mode == "chunked" {
				w.(http.Flusher).Flush() // without it the server adds a Content-Length to a short answer
			}
		})
		if _, err := c.Get(t.Context(), base+"/", nil, 100); !errors.Is(err, safehttp.ErrTooLarge) {
			t.Fatalf("%s: %v", mode, err)
		}
		if n.got() != 1 {
			t.Errorf("%s: %d tries, want 1", mode, n.got())
		}
		wantSleeps(t, clock)
	}
}

func TestHostNamesInErrorsAreKeptShort(t *testing.T) {
	c, _ := serve(t, func(http.ResponseWriter, *http.Request) {})
	long := strings.Repeat("a", 5000) + ".example"
	_, err := c.Get(t.Context(), "https://"+long+"/exports/SECRETKEY", nil, 10)
	if !errors.Is(err, safehttp.ErrHost) || len(err.Error()) > 300 {
		t.Errorf("a very long host: %d characters, %v", len(err.Error()), errors.Is(err, safehttp.ErrHost))
	}
	_, err = c.Get(t.Context(), "https://Ev!l$'(x).Example/", nil, 10)
	if !errors.Is(err, safehttp.ErrHost) {
		t.Fatal(err)
	}
	if strings.ContainsAny(err.Error(), "!$'()") || !strings.Contains(err.Error(), "ev_l___x_.example") {
		t.Errorf("the host is not cleaned: %v", err)
	}
}

func TestSizeLimitEdgeValues(t *testing.T) {
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/empty" {
			return
		}
		io.WriteString(w, "x")
	})
	if reply, err := c.Get(t.Context(), base+"/empty", nil, 0); err != nil || len(reply.Body) != 0 {
		t.Errorf("an empty answer fits a limit of 0: %v, %v", reply, err)
	}
	if _, err := c.Get(t.Context(), base+"/", nil, 0); !errors.Is(err, safehttp.ErrTooLarge) {
		t.Errorf("limit 0: %v", err)
	}
	if _, err := c.Get(t.Context(), base+"/", nil, -5); !errors.Is(err, safehttp.ErrTooLarge) {
		t.Errorf("a negative limit is the strictest one, got %v", err)
	}
	if reply, err := c.Get(t.Context(), base+"/", nil, 1<<62); err != nil || string(reply.Body) != "x" {
		t.Errorf("a huge limit must not overflow: %v, %v", reply, err)
	}
	if reply, err := c.Get(t.Context(), base+"/", nil, 1<<63-1); err != nil || string(reply.Body) != "x" {
		t.Errorf("the largest limit must not overflow: %v, %v", reply, err)
	}
}

func TestStopsReadingAtTheLimitOfAnEndlessBody(t *testing.T) {
	// A server that never stops must not be read to the end, nor held in memory. The handler stops by itself after
	// 128 MiB so a broken client ends the test and does not fill the machine.
	const limit, cap = 1 << 20, 128 << 20
	var written atomic.Int64
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		chunk := bytes.Repeat([]byte("y"), 32<<10)
		for written.Load() < cap {
			n, err := w.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				return
			}
		}
	})
	reply, err := c.Get(t.Context(), base+"/", nil, limit)
	if reply != nil || !errors.Is(err, safehttp.ErrTooLarge) {
		t.Fatalf("got %v, %v", reply, err)
	}
	if got := written.Load(); got > 32<<20 {
		t.Errorf("the client read %d MiB of a body it would refuse after 1 MiB", got>>20)
	}
}

func gzipOf(t *testing.T, plain []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestSizeLimitCountsUnpackedBytes(t *testing.T) {
	plain := make([]byte, 8<<20) // 8 MiB of zeros packs to about 8 KiB
	packed := gzipOf(t, plain)
	const limit = 64 << 10
	if len(packed) >= limit {
		t.Fatalf("test is wrong: %d packed bytes are not under the limit", len(packed))
	}
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(packed)
	})
	reply, err := c.Get(t.Context(), base+"/", nil, limit)
	if reply != nil || !errors.Is(err, safehttp.ErrTooLarge) {
		t.Fatalf("a small answer that grows to 8 MiB got through: %v, %v", reply, err)
	}
	// Under the limit unpacked, the caller gets the plain bytes.
	reply, err = c.Get(t.Context(), base+"/", nil, int64(len(plain)))
	if err != nil || !bytes.Equal(reply.Body, plain) {
		t.Fatalf("unpacking at the exact size: %d bytes, %v", len(reply.Body), err)
	}
	if _, err = c.Get(t.Context(), base+"/", nil, int64(len(plain))-1); !errors.Is(err, safehttp.ErrTooLarge) {
		t.Fatalf("one byte under the unpacked size: %v", err)
	}
}

func TestAGzFileIsTheCallersToUnpack(t *testing.T) {
	packed := gzipOf(t, []byte("hello"))
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip") // a file, not a transfer encoding
		w.Write(packed)
	})
	reply, err := c.Get(t.Context(), base+"/f.csv.gz", nil, 1000)
	if err != nil || !bytes.Equal(reply.Body, packed) {
		t.Fatalf("%v, %v", reply, err)
	}
}

func TestACutOffBodyIsAnError(t *testing.T) {
	var n counter
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		w.Header().Set("Content-Length", "100")
		w.Write([]byte("only ten b"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	reply, err := c.Get(t.Context(), base+"/", nil, 1000)
	if reply != nil || err == nil {
		t.Fatalf("a cut-off body came back as an answer: %v, %v", reply, err)
	}
	if !errors.Is(err, safehttp.ErrNetwork) || errors.Is(err, safehttp.ErrTooLarge) {
		t.Errorf("got %v, want ErrNetwork", err)
	}
	if n.got() != 3 {
		t.Errorf("%d tries, want 3: a cut-off is a network error", n.got())
	}
	wantSleeps(t, clock, time.Second, 4*time.Second)
}

func TestACutOffGzipBodyIsAnError(t *testing.T) {
	packed := gzipOf(t, bytes.Repeat([]byte("abc"), 10000))
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(packed[:len(packed)/2])
	})
	reply, err := c.Get(t.Context(), base+"/", nil, 1<<20)
	if reply != nil || !errors.Is(err, safehttp.ErrNetwork) {
		t.Fatalf("got %v, %v", reply, err)
	}
}

func TestRetriesThreeTimesThenFails(t *testing.T) {
	for _, code := range []int{429, 500, 502, 503, 504, 599} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			var n counter
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
				n.hit()
				w.WriteHeader(code)
			})
			start := time.Now()
			reply, err := c.Get(t.Context(), base+"/", nil, 100)
			if reply != nil {
				t.Fatal("got a reply")
			}
			wantStatus(t, err, code)
			if n.got() != 3 {
				t.Errorf("%d tries, want 3", n.got())
			}
			wantSleeps(t, clock, time.Second, 4*time.Second)
			if time.Since(start) > time.Second {
				t.Errorf("the test really waited")
			}
		})
	}
}

func TestRetryCanRecover(t *testing.T) {
	for _, failures := range []int{1, 2} {
		var n counter
		c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
			n.hit()
			if n.got() <= failures {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			io.WriteString(w, "fine")
		})
		reply, err := c.Get(t.Context(), base+"/", nil, 100)
		if err != nil || string(reply.Body) != "fine" {
			t.Fatalf("%d failures: %v, %v", failures, reply, err)
		}
		if n.got() != failures+1 {
			t.Errorf("%d tries", n.got())
		}
		if failures == 1 {
			wantSleeps(t, clock, time.Second)
		} else {
			wantSleeps(t, clock, time.Second, 4*time.Second)
		}
	}
}

func TestDoesNotRetryNotFoundOrAnyOtherFourHundred(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 405, 408, 410, 418, 451} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			var n counter
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
				n.hit()
				w.WriteHeader(code)
			})
			_, err := c.Get(t.Context(), base+"/", nil, 100)
			wantStatus(t, err, code)
			if n.got() != 1 {
				t.Errorf("%d tries, want 1", n.got())
			}
			wantSleeps(t, clock)
		})
	}
}

func TestRetryAfterIsObeyedAndCapped(t *testing.T) {
	c0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, header string
		want         []time.Duration
	}{
		{"seconds", "7", []time.Duration{7 * time.Second, 7 * time.Second}},
		{"zero", "0", []time.Duration{0, 0}},
		{"a minute", "60", []time.Duration{time.Minute, time.Minute}},
		{"more than a minute", "61", []time.Duration{time.Minute, time.Minute}},
		{"an hour", "3600", []time.Duration{time.Minute, time.Minute}},
		{"a day", "86400", []time.Duration{time.Minute, time.Minute}},
		{"does not fit a number", "99999999999999999999999999", []time.Duration{time.Minute, time.Minute}},
		{"a date", c0.Add(30 * time.Second).Format(http.TimeFormat), []time.Duration{30 * time.Second, 0}},
		{"a date in the past", c0.Add(-time.Hour).Format(http.TimeFormat), []time.Duration{0, 0}},
		{"a date far away", c0.Add(48 * time.Hour).Format(http.TimeFormat), []time.Duration{time.Minute, time.Minute}},
		{"nonsense falls back", "soon", []time.Duration{time.Second, 4 * time.Second}},
		{"negative falls back", "-3", []time.Duration{time.Second, 4 * time.Second}},
		{"fraction falls back", "1.5", []time.Duration{time.Second, 4 * time.Second}},
		{"empty falls back", "", []time.Duration{time.Second, 4 * time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				w.WriteHeader(http.StatusTooManyRequests)
			})
			_, err := c.Get(t.Context(), base+"/", nil, 100)
			wantStatus(t, err, 429)
			wantSleeps(t, clock, tc.want...)
		})
	}
}

func TestRetryAfterOnlyForTheTriedStatuses(t *testing.T) {
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusNotFound)
	})
	_, err := c.Get(t.Context(), base+"/", nil, 100)
	wantStatus(t, err, 404)
	wantSleeps(t, clock)

	c, clock = serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	_, err = c.Get(t.Context(), base+"/", nil, 100)
	wantStatus(t, err, 503)
	wantSleeps(t, clock, 5*time.Second, 5*time.Second)
}

func TestRetryAfterHeaderIsPerTry(t *testing.T) {
	var n counter
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		if n.got() == 1 {
			w.Header().Set("Retry-After", "9")
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	_, err := c.Get(t.Context(), base+"/", nil, 100)
	wantStatus(t, err, 503)
	wantSleeps(t, clock, 9*time.Second, 4*time.Second)
}

func TestNetworkErrorsAreRetried(t *testing.T) {
	var n counter
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		panic(http.ErrAbortHandler) // the connection closes without an answer
	})
	reply, err := c.Get(t.Context(), base+"/", nil, 100)
	if reply != nil || !errors.Is(err, safehttp.ErrNetwork) {
		t.Fatalf("got %v, %v", reply, err)
	}
	if n.got() != 3 {
		t.Errorf("%d tries, want 3", n.got())
	}
	wantSleeps(t, clock, time.Second, 4*time.Second)
}

func TestACancelledContextEndsTheWait(t *testing.T) {
	var n counter
	ctx, cancel := context.WithCancel(t.Context())
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		cancel() // the caller gives up while the first answer is a 500
		w.WriteHeader(http.StatusInternalServerError)
	})
	reply, err := c.Get(ctx, base+"/", nil, 100)
	if reply != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, %v; want context.Canceled", reply, err)
	}
	if n.got() != 1 {
		t.Errorf("%d tries after the context was cancelled", n.got())
	}
	wantSleeps(t, clock)
}

func TestACancelledContextSendsNothing(t *testing.T) {
	var n counter
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) { n.hit() })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, call := range []func() error{
		func() error { _, err := c.Get(ctx, base+"/", nil, 100); return err },
		func() error { _, err := c.Post(ctx, base+"/", nil, nil, 100); return err },
	} {
		if err := call(); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
	}
	if n.got() != 0 {
		t.Errorf("%d requests", n.got())
	}
	wantSleeps(t, clock)
}

func TestACallersDeadlineIsNotRetried(t *testing.T) {
	var n counter
	ctx, expire := expiring(t.Context())
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		n.hit()
		expire() // the deadline passes while the server is busy
		<-r.Context().Done()
	})
	_, err := c.Get(ctx, base+"/", nil, 100)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if n.got() != 1 {
		t.Errorf("%d tries after the caller's time was up", n.got())
	}
	wantSleeps(t, clock)
}

func TestKeepsNoCookies(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	c, _ := serve(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Cookie"))
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
		}
	})
	for _, p := range []string{"/a", "/c"} {
		if _, err := c.Get(t.Context(), base+p, nil, 100); err != nil {
			t.Fatal(err)
		}
	}
	for i, s := range seen {
		if s != "" {
			t.Errorf("request %d carried the cookie %q", i, s)
		}
	}
}

func TestOneClientForManyGoroutines(t *testing.T) {
	var firsts sync.Map
	c, clock := serve(t, func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Id")
		switch r.URL.Path {
		case "/ok":
			io.WriteString(w, "ok "+id)
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/echo":
			b, _ := io.ReadAll(r.Body)
			w.Write(b)
		case "/flaky":
			if _, seen := firsts.LoadOrStore(id, true); !seen {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			io.WriteString(w, "flaky "+id)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		}
	})
	var wg sync.WaitGroup
	var bad atomic.Int32
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 12; i++ {
				id := fmt.Sprintf("g%d-%d", g, i)
				h := map[string]string{"X-Id": id}
				if r, err := c.Get(t.Context(), base+"/ok", h, 100); err != nil || string(r.Body) != "ok "+id {
					bad.Add(1)
				}
				if r, err := c.Get(t.Context(), base+"/redirect", h, 100); err != nil || string(r.Body) != "ok "+id {
					bad.Add(1)
				}
				if r, err := c.Post(t.Context(), base+"/echo", h, []byte(id), 100); err != nil || string(r.Body) != id {
					bad.Add(1)
				}
				if r, err := c.Get(t.Context(), base+"/flaky", h, 100); err != nil || string(r.Body) != "flaky "+id {
					bad.Add(1)
				}
				var se *safehttp.StatusError
				if _, err := c.Get(t.Context(), base+"/missing", h, 100); !errors.As(err, &se) || se.Code != 404 {
					bad.Add(1)
				}
				_ = c.Now()
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Errorf("%d wrong answers", bad.Load())
	}
	if got := len(clock.Slept()); got != 24*12 {
		t.Errorf("%d pauses, want %d", got, 24*12)
	}
}

func TestSleepEndsAtOnceWhenTheContextIsCancelled(t *testing.T) {
	c := safehttp.New([]string{host})
	ctx, cancel := context.WithCancel(t.Context())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	done := make(chan error, 1)
	go func() { done <- c.Sleep(ctx, time.Hour) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("went on waiting after the cancel")
	}
	if err := c.Sleep(ctx, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("an already cancelled context with no wait: %v", err)
	}
	if err := c.Sleep(t.Context(), 5*time.Millisecond); err != nil {
		t.Errorf("a short wait: %v", err)
	}
	if err := c.Sleep(t.Context(), -time.Second); err != nil {
		t.Errorf("a negative wait: %v", err)
	}
}

func TestNowIsTheClock(t *testing.T) {
	c := safehttp.New([]string{host})
	if d := time.Since(c.Now()); d < 0 || d > time.Minute {
		t.Errorf("Now is %v away from the real time", d)
	}
}
