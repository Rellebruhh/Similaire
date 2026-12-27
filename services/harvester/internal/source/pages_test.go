package source

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

// A fake launch site. It answers from a table, writes down every request and when it came, and can be told to do
// something with every request (to let the clock run during an answer, or to end the run).

const lsHost = "launch.example"

type lsFile struct {
	status int // 0 is 200
	body   string
	header map[string]string
	to     string // Location of a redirect
	fn     func(w http.ResponseWriter, r *http.Request)
}

type lsHit struct {
	Path string
	At   time.Time
}

type lsSite struct {
	t     *testing.T
	mu    sync.Mutex
	clock *safehttptest.Clock
	c     *safehttp.Client
	files map[string]lsFile
	hits  []lsHit
	each  func(path string)
}

const lsOpenRobots = "User-agent: *\nAllow: /\n"

func newLS(t *testing.T, robots string) *lsSite {
	t.Helper()
	s := &lsSite{t: t, files: map[string]lsFile{}}
	s.files["/robots.txt"] = lsFile{body: robots}
	s.c, s.clock = safehttptest.New(t, http.HandlerFunc(s.serve), lsHost)
	return s
}

func (s *lsSite) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	path := r.URL.RequestURI()
	s.hits = append(s.hits, lsHit{path, s.clock.Now()})
	f, ok := s.files[path]
	each := s.each
	s.mu.Unlock()
	if each != nil {
		each(path)
	}
	switch {
	case !ok:
		http.NotFound(w, r)
	case f.fn != nil:
		f.fn(w, r)
	case f.to != "":
		w.Header().Set("Location", f.to)
		w.WriteHeader(http.StatusFound)
	default:
		for k, v := range f.header {
			w.Header().Set(k, v)
		}
		if f.status != 0 {
			w.WriteHeader(f.status)
		}
		_, _ = w.Write([]byte(f.body))
	}
}

func (s *lsSite) set(path string, f lsFile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = f
}

func (s *lsSite) setBody(path, body string) { s.set(path, lsFile{body: body}) }

// sitemap serves the sitemap with the given paths. "/p/a@2026-12-01" gives a page a last-modified date.
func (s *lsSite) sitemap(paths ...string) {
	s.setBody("/sitemap.xml", lsSitemapXML(paths...))
}

func lsSitemapXML(paths ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
	for _, p := range paths {
		path, mod, _ := strings.Cut(p, "@")
		b.WriteString("<url><loc>https://" + lsHost + path + "</loc>")
		if mod != "" {
			b.WriteString("<lastmod>" + mod + "</lastmod>")
		}
		b.WriteString("</url>")
	}
	b.WriteString("</urlset>")
	return b.String()
}

// page serves a product page with the given name, app link and optional extra properties of the object.
func (s *lsSite) page(path, name, link string, extra ...string) {
	s.setBody(path, lsAppPage(name, link, extra...))
}

func lsAppPage(name, link string, extra ...string) string {
	obj := fmt.Sprintf(`{"@type":"SoftwareApplication","name":%q,"description":"About %s","sameAs":[%q]`, name, name, link)
	for _, e := range extra {
		obj += "," + e
	}
	obj += "}"
	return "<html><head><script type=\"application/ld+json\">" + obj + "</script></head><body></body></html>"
}

func (s *lsSite) paths(prefix string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, h := range s.hits {
		if strings.HasPrefix(h.Path, prefix) {
			out = append(out, h.Path)
		}
	}
	return out
}

func (s *lsSite) pageHits() []lsHit {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []lsHit
	for _, h := range s.hits {
		if strings.HasPrefix(h.Path, "/p/") {
			out = append(out, h)
		}
	}
	return out
}

func lsSource() Source {
	return Source{Name: "launchsite", URLs: []string{"https://" + lsHost + "/sitemap.xml"}, Page: `^https://launch\.example/p/[^/]+$`}
}

func lsLimits(t testing.TB) Limits {
	t.Helper()
	_, l := realPolicy(t)
	return l
}

func lsURL(path string) string { return "https://" + lsHost + path }

type lsRun struct {
	pages []Page
	gone  []string
	err   error
}

func (s *lsSite) run(known ...Page) lsRun {
	return s.runWith(s.t.Context(), lsLimits(s.t), known...)
}

func (s *lsSite) runWith(ctx context.Context, l Limits, known ...Page) lsRun {
	s.t.Helper()
	p, g, err := Pages(ctx, s.c, lsSource(), l, known, s.clock.Now())
	return lsRun{p, g, err}
}

// isLine says whether a page is the line of the state that holds when the whole sitemap was last read.
func isLine(p Page) bool { return p.URL == lsURL("/sitemap.xml") }

// real lists the pages that were read or are gone: not the line of the sitemap and not the addresses that wait.
func (r lsRun) real() []Page {
	var out []Page
	for _, p := range r.pages {
		if !isLine(p) && (!p.ReadAt.IsZero() || p.GoneSince != nil) {
			out = append(out, p)
		}
	}
	return out
}

// page is a page that was read or is gone, or nil.
func (r lsRun) page(path string) *Page {
	for _, p := range r.real() {
		if p.URL == lsURL(path) {
			q := p
			return &q
		}
	}
	return nil
}

// entry is whatever the state holds for an address, also one that waits.
func (r lsRun) entry(path string) *Page {
	for i := range r.pages {
		if r.pages[i].URL == lsURL(path) {
			return &r.pages[i]
		}
	}
	return nil
}

// line is the time the whole sitemap was last read, or nil.
func (r lsRun) line() *Page { return r.entry("/sitemap.xml") }

func (r lsRun) urls() []string {
	var out []string
	for _, p := range r.real() {
		out = append(out, strings.TrimPrefix(p.URL, "https://"+lsHost))
	}
	return out
}

// lsKnown is a page that was read daysAgo days before the clock's start, and had the given app link.
func lsKnown(path string, daysAgo int, link string) Page {
	u := lsURL(path)
	read := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC).Add(-time.Duration(daysAgo) * 24 * time.Hour)
	c := Candidate{Source: "launchsite", SourceURL: u, Name: "Old " + path, URL: &link, Topics: []string{}}
	return Page{URL: u, ReadAt: read, Candidate: &c}
}

func lsGone(path string, readDaysAgo, goneDaysAgo int) Page {
	p := lsKnown(path, readDaysAgo, "https://x.example")
	p.Candidate = nil
	g := testNow.Add(-time.Duration(goneDaysAgo) * 24 * time.Hour)
	p.GoneSince = &g
	return p
}

// lsOldLine says that the whole sitemap was last read long ago. A page that is new to the state is then not older than
// that, so the dates that a test gives its pages after it are their own.
func lsOldLine() Page {
	return Page{URL: lsURL("/sitemap.xml"), ReadAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}
}

// lsUpgraded is what a line of the state without not_before becomes when the state is read: it counts from the day it was
// read.
func lsUpgraded(p Page) Page {
	p = fitPage(p, testNow)
	if p.NotBefore == nil && p.GoneSince == nil {
		nb := p.ReadAt
		p.NotBefore = &nb
	}
	return p
}

func isErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("error = %v, want one that is %v", err, want)
	}
}

func TestPagesAreReadFromTheSitemap(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a@2026-12-01", "/p/b", "/about", "/p/c/d", "/q/e")
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2026-01-02"`)
	s.page("/p/b", "B", "https://b.example/")
	got := s.run(lsOldLine())
	if got.err != nil {
		t.Fatal(got.err)
	}
	if want := []string{"/p/a", "/p/b"}; !reflect.DeepEqual(got.urls(), want) {
		t.Fatalf("pages %v, want %v", got.urls(), want)
	}
	a, b := got.page("/p/a"), got.page("/p/b")
	if a.Candidate == nil || a.Candidate.Name != "A" || a.Candidate.Source != "launchsite" || a.Candidate.SourceURL != lsURL("/p/a") {
		t.Fatalf("a: %+v", a.Candidate)
	}
	// The date of the page wins over the sitemap's, and without either the app has none.
	if d := a.Candidate.CreatedAt; d == nil || !d.Equal(*at("2026-01-02T00:00:00Z")) {
		t.Errorf("a's date %v", d)
	}
	if b.Candidate.CreatedAt != nil {
		t.Errorf("b has a date: %v", b.Candidate.CreatedAt)
	}
	if !a.ReadAt.Equal(testNow) || a.GoneSince != nil {
		t.Errorf("a: read at %v, gone since %v", a.ReadAt, a.GoneSince)
	}
	if len(got.gone) != 0 {
		t.Errorf("gone %v", got.gone)
	}
	// Robots.txt comes first, once, then the sitemap, then the pages.
	if want := []string{"/robots.txt", "/sitemap.xml", "/p/a", "/p/b"}; !reflect.DeepEqual(s.paths("/"), want) {
		t.Errorf("requests %v, want %v", s.paths("/"), want)
	}
}

func TestDateComesFromTheSitemapWhenThePageHasNone(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a@2025-02-01", "/p/b@2025-03-01T10:00:00.000Z", "/p/c@2025-04-01")
	s.page("/p/a", "A", "https://a.example/")
	s.page("/p/b", "B", "https://b.example/", `"datePublished":"not a date"`)
	s.page("/p/c", "C", "https://c.example/", `"datePublished":"2024-01-01"`)
	got := s.run(lsOldLine())
	if got.err != nil {
		t.Fatal(got.err)
	}
	for path, want := range map[string]string{"/p/a": "2025-02-01T00:00:00Z", "/p/b": "2025-03-01T10:00:00Z", "/p/c": "2024-01-01T00:00:00Z"} {
		d := got.page(path).Candidate.CreatedAt
		if d == nil || !d.Equal(*at(want)) {
			t.Errorf("%s: date %v, want %s", path, d, want)
		}
	}
}

func TestNoPermissionReadsNothing(t *testing.T) {
	known := []Page{lsKnown("/p/a", 10, "https://a.example/"), lsKnown("/p/b", 100, "https://b.example/"), lsGone("/p/g", 100, 5)}
	setup := func(s *lsSite) {
		s.sitemap("/p/a", "/p/b", "/p/new")
		for _, p := range []string{"/p/a", "/p/b", "/p/new"} {
			s.page(p, "N"+p, "https://x.example/")
		}
	}
	for name, mk := range map[string]func(s *lsSite){
		"the site starts to disallow its product pages": func(s *lsSite) { s.setBody("/robots.txt", "User-agent: *\nDisallow: /p/\n") },
		"it disallows everything":                       func(s *lsSite) { s.setBody("/robots.txt", "User-agent: *\nDisallow: /\n") },
		"it disallows us by name": func(s *lsSite) {
			s.setBody("/robots.txt", "User-agent: *\nAllow: /\n\nUser-agent: similaire-harvester\nDisallow: /\n")
		},
		"it refuses search":       func(s *lsSite) { s.setBody("/robots.txt", "User-agent: *\nContent-Signal: search=no\nAllow: /\n") },
		"it refuses AI input":     func(s *lsSite) { s.setBody("/robots.txt", "User-agent: *\nContent-Signal: ai-input=no\nAllow: /\n") },
		"robots.txt is gone":      func(s *lsSite) { delete(s.files, "/robots.txt") },
		"robots.txt is forbidden": func(s *lsSite) { s.set("/robots.txt", lsFile{status: 403}) },
		"robots.txt is broken":    func(s *lsSite) { s.set("/robots.txt", lsFile{status: 500}) },
		"robots.txt is a web page": func(s *lsSite) {
			s.set("/robots.txt", lsFile{body: "<!doctype html><html><body>Welcome</body></html>", header: map[string]string{"Content-Type": "text/html; charset=utf-8"}})
		},
		"robots.txt is too large": func(s *lsSite) {
			s.setBody("/robots.txt", "User-agent: *\nAllow: /\n"+strings.Repeat("# filler\n", 200000))
		},
		"robots.txt asks for a pause that no run can keep": func(s *lsSite) {
			s.setBody("/robots.txt", "User-agent: *\nCrawl-delay: 100000\nAllow: /\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLS(t, lsOpenRobots)
			setup(s)
			mk(s)
			got := s.run(known...)
			isErr(t, got.err, errNoPermission)
			if got.err == nil || !strings.Contains(got.err.Error(), "launchsite") {
				t.Errorf("the error does not name the site: %v", got.err)
			}
			if h := s.pageHits(); len(h) != 0 {
				t.Errorf("pages were requested: %v", h)
			}
			if h := s.paths("/sitemap"); len(h) != 0 && !strings.Contains(name, "starts to disallow") {
				t.Errorf("the sitemap was requested: %v", h)
			}
			// What was known stays, in order, and what was gone stays gone.
			if want := []string{"/p/a", "/p/b", "/p/g"}; !reflect.DeepEqual(got.urls(), want) {
				t.Errorf("pages %v, want %v", got.urls(), want)
			}
			for _, p := range known {
				if q := got.page(strings.TrimPrefix(p.URL, "https://"+lsHost)); !reflect.DeepEqual(*q, lsUpgraded(p)) {
					t.Errorf("%s changed: %+v", p.URL, *q)
				}
			}
			if want := []string{lsURL("/p/g")}; !reflect.DeepEqual(got.gone, want) {
				t.Errorf("gone %v, want %v", got.gone, want)
			}
		})
	}
}

func TestRobotsIsReadOnEveryRun(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/")
	s.run()
	s.run()
	if got := s.paths("/robots.txt"); len(got) != 2 {
		t.Errorf("robots.txt read %d times in two runs", len(got))
	}
}

func TestOnlyAllowedPagesAreRead(t *testing.T) {
	s := newLS(t, "User-agent: *\nDisallow: /p/secret\nDisallow: /*?preview=\n")
	s.sitemap("/p/secret-one", "/p/ok", "/p/two?preview=1", "/p/three")
	for _, p := range []string{"/p/secret-one", "/p/ok", "/p/two?preview=1", "/p/three"} {
		s.page(p, "N"+p, "https://x.example/")
	}
	// A page that is known and no longer allowed is neither read nor gone: it stays as it was.
	got := s.run(lsKnown("/p/secret-old", 200, "https://old.example/"), lsKnown("/p/secret-one", 200, "https://one.example/"))
	if got.err != nil {
		t.Fatal(got.err)
	}
	if want := []string{"/p/ok", "/p/three"}; !reflect.DeepEqual(s.paths("/p/"), want) {
		t.Errorf("read %v, want %v", s.paths("/p/"), want)
	}
	if want := []string{lsURL("/p/secret-old")}; !reflect.DeepEqual(got.gone, want) {
		t.Errorf("gone %v, want only the page that left the sitemap: %v", got.gone, want)
	}
	one := got.page("/p/secret-one")
	if one == nil || one.Candidate == nil || one.Candidate.Name != "Old /p/secret-one" || !one.ReadAt.Before(testNow) {
		t.Errorf("secret-one: %+v", one)
	}
	// secret-old left the sitemap, and the whole sitemap was read.
	if old := got.page("/p/secret-old"); old == nil || old.GoneSince == nil {
		t.Errorf("secret-old: %+v", old)
	}
}

func TestTheSitemapNeedsPermissionToo(t *testing.T) {
	s := newLS(t, "User-agent: *\nDisallow: /sitemap.xml\n")
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/")
	got := s.run(lsKnown("/p/b", 100, "https://b.example/"))
	isErr(t, got.err, errNoPermission)
	if len(s.paths("/sitemap")) != 0 || len(s.pageHits()) != 0 {
		t.Errorf("requests %v", s.paths("/"))
	}
	if got.page("/p/b") == nil || got.page("/p/b").GoneSince != nil {
		t.Errorf("b: %+v", got.page("/p/b"))
	}
}

func TestUnreadPagesComeFirst(t *testing.T) {
	l := lsLimits(t)
	l.PagesPerSitePerRun = 2
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/read91", "/p/read89", "/p/unread")
	for _, p := range []string{"/p/read91", "/p/read89", "/p/unread"} {
		s.page(p, "N"+p, "https://same.example/"+p)
	}
	got := s.runWith(t.Context(), l, lsKnown("/p/read91", 91, "https://same.example//p/read91"), lsKnown("/p/read89", 89, "https://same.example//p/read89"))
	if got.err != nil {
		t.Fatal(got.err)
	}
	// The unread page first, then the one that was read 91 days ago. The one read 89 days ago is not read at all.
	if want := []string{"/p/unread", "/p/read91"}; !reflect.DeepEqual(s.paths("/p/"), want) {
		t.Errorf("read %v, want %v", s.paths("/p/"), want)
	}
	if p := got.page("/p/read89"); p == nil || !p.ReadAt.Equal(testNow.Add(-89*24*time.Hour)) || p.Candidate.Name != "Old /p/read89" {
		t.Errorf("read89 was not kept as it was: %+v", p)
	}
	if p := got.page("/p/read91"); !p.ReadAt.Equal(testNow) {
		t.Errorf("read91 was not read again: %+v", p)
	}
}

func TestExactlyNinetyDaysIsNotYetDue(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a", "/p/b")
	s.page("/p/a", "A", "https://a.example/")
	s.page("/p/b", "B", "https://b.example/")
	got := s.run(lsKnown("/p/a", 90, "https://a.example/"), lsKnown("/p/b", 91, "https://b.example/"))
	if want := []string{"/p/b"}; !reflect.DeepEqual(s.paths("/p/"), want) || got.err != nil {
		t.Errorf("read %v (%v), want %v", s.paths("/p/"), got.err, want)
	}
}

func TestOrderOfReading(t *testing.T) {
	l := lsLimits(t)
	s := newLS(t, lsOpenRobots)
	// Unread pages: newest last-modified date first, no date last, equal dates by address.
	s.sitemap("/p/u-old@2025-01-01", "/p/u-nodate", "/p/u-new@2026-12-01", "/p/u-b@2026-06-01", "/p/u-a@2026-06-01",
		"/p/d-newer", "/p/d-older", "/p/d-oldest")
	for _, p := range []string{"/p/u-old", "/p/u-nodate", "/p/u-new", "/p/u-b", "/p/u-a", "/p/d-newer", "/p/d-older", "/p/d-oldest"} {
		s.page(p, "N"+p, "https://x.example/"+p)
	}
	// Due pages come after them, the longest unread first.
	got := s.runWith(t.Context(), l,
		lsKnown("/p/d-newer", 100, "https://x.example//p/d-newer"),
		lsKnown("/p/d-oldest", 400, "https://x.example//p/d-oldest"),
		lsKnown("/p/d-older", 200, "https://x.example//p/d-older"))
	if got.err != nil {
		t.Fatal(got.err)
	}
	want := []string{"/p/u-new", "/p/u-a", "/p/u-b", "/p/u-old", "/p/u-nodate", "/p/d-oldest", "/p/d-older", "/p/d-newer"}
	if !reflect.DeepEqual(s.paths("/p/"), want) {
		t.Errorf("read in this order: %v\nwant: %v", s.paths("/p/"), want)
	}
}

func TestDailyLimitAndPace(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	var paths []string
	for i := 0; i < 3001; i++ {
		paths = append(paths, fmt.Sprintf("/p/app-%04d", i))
	}
	s.sitemap(paths...)
	for _, p := range paths {
		s.files[p] = lsFile{body: lsAppPage("N", "https://x.example/"+strings.TrimPrefix(p, "/p/"))}
	}
	got := s.run()
	if got.err != nil {
		t.Fatal(got.err)
	}
	hits := s.pageHits()
	if len(hits) != 3000 {
		t.Fatalf("%d page requests, want 3000", len(hits))
	}
	if len(got.real()) != 3000 {
		t.Errorf("%d pages, want 3000", len(got.real()))
	}
	// One a second on the fake clock: every request, also the first page after robots.txt and the sitemap.
	all := make([]lsHit, 0, len(s.hits))
	s.mu.Lock()
	all = append(all, s.hits...)
	s.mu.Unlock()
	for i := 1; i < len(all); i++ {
		if d := all[i].At.Sub(all[i-1].At); d != time.Second {
			t.Fatalf("request %d (%s) came %v after the one before", i, all[i].Path, d)
		}
	}
	for _, d := range s.clock.Slept() {
		if d != time.Second {
			t.Fatalf("slept %v", d)
		}
	}
}

func TestRequestsAreCountedFromStartToStart(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a", "/p/b", "/p/c")
	for _, p := range []string{"/p/a", "/p/b", "/p/c"} {
		s.page(p, "N"+p, "https://x.example/"+p)
	}
	// Every page takes 0.7 seconds, and the third 1.5 seconds.
	s.each = func(path string) {
		switch path {
		case "/p/a", "/p/b":
			s.clock.Set(s.clock.Now().Add(700 * time.Millisecond))
		case "/p/c":
			s.clock.Set(s.clock.Now().Add(1500 * time.Millisecond))
		}
	}
	got := s.run()
	if got.err != nil {
		t.Fatal(got.err)
	}
	var starts []time.Duration
	hits := s.pageHits()
	for i := 1; i < len(hits); i++ {
		starts = append(starts, hits[i].At.Sub(hits[i-1].At))
	}
	// The start of b is 1 s after the start of a, although a took 0.7 s of it (a pause of 0.3), and so on. The clock is
	// moved inside the handler, so a hit's time is the one before the move.
	if want := []time.Duration{time.Second, time.Second}; !reflect.DeepEqual(starts, want) {
		t.Errorf("starts %v, want %v", starts, want)
	}
	slept := s.clock.Slept()
	// robots.txt, sitemap: 1 s each; a -> b: 0.3 s; b -> c: 0.3 s.
	if len(slept) < 2 || slept[len(slept)-1] != 300*time.Millisecond || slept[len(slept)-2] != 300*time.Millisecond {
		t.Errorf("pauses %v", slept)
	}
	// A request that takes longer than the interval is followed by no pause at all.
	before := len(s.clock.Slept())
	s.sitemap("/p/c")
	s.run(lsKnown("/p/c", 200, "https://x.example//p/c"))
	for _, d := range s.clock.Slept()[before:] {
		if d <= 0 {
			t.Errorf("a pause of %v", d)
		}
	}
}

func TestCrawlDelayInPages(t *testing.T) {
	for name, tc := range map[string]struct {
		robots string
		gap    time.Duration
	}{
		"longer than ours is the pause":               {"User-agent: *\nCrawl-delay: 3\nAllow: /\n", 3 * time.Second},
		"fractions":                                   {"User-agent: *\nCrawl-delay: 1.5\nAllow: /\n", 1500 * time.Millisecond},
		"shorter than ours is no reason to go faster": {"User-agent: *\nCrawl-delay: 0.2\nAllow: /\n", time.Second},
		"of another crawler is not ours":              {"User-agent: SemrushBot\nCrawl-delay: 10\n\nUser-agent: *\nAllow: /\n", time.Second},
		"of our own group":                            {"User-agent: *\nCrawl-delay: 9\n\nUser-agent: similaire-harvester\nCrawl-delay: 2\n", 2 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLS(t, tc.robots)
			s.sitemap("/p/a", "/p/b", "/p/c")
			for _, p := range []string{"/p/a", "/p/b", "/p/c"} {
				s.page(p, "N"+p, "https://x.example/"+p)
			}
			if got := s.run(); got.err != nil {
				t.Fatal(got.err)
			}
			hits := s.pageHits()
			if len(hits) != 3 {
				t.Fatalf("%d pages read", len(hits))
			}
			for i := 1; i < len(hits); i++ {
				if d := hits[i].At.Sub(hits[i-1].At); d != tc.gap {
					t.Errorf("page %d came %v after the one before, want %v", i, d, tc.gap)
				}
			}
		})
	}
}

func TestChangedLinkLosesItsDate(t *testing.T) {
	for name, tc := range map[string]struct {
		old, now string
		keeps    bool
	}{
		"another link":                     {"https://old.example/", "https://new.example/", false},
		"another path":                     {"https://app.example/a", "https://app.example/b", false},
		"the same link":                    {"https://app.example/", "https://app.example/", true},
		"a final slash and a capital host": {"https://App.example", "https://app.example/", true},
		"http and https":                   {"http://app.example/", "https://app.example/", false},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLS(t, lsOpenRobots)
			s.sitemap("/p/a@2025-01-01")
			s.page("/p/a", "A", tc.now, `"datePublished":"2024-05-05"`)
			old := lsKnown("/p/a", 100, tc.old)
			old.Candidate.CreatedAt = at("2024-05-05T00:00:00Z")
			got := s.run(old)
			if got.err != nil {
				t.Fatal(got.err)
			}
			c := got.page("/p/a").Candidate
			if c == nil {
				t.Fatal("no candidate")
			}
			if tc.keeps != (c.CreatedAt != nil) {
				t.Errorf("date %v, keeps = %v", c.CreatedAt, tc.keeps)
			}
			if lsDeref(c.URL) != tc.now {
				t.Errorf("the new link is not the one on the page: %v", lsDeref(c.URL))
			}
		})
	}
	t.Run("the date from the sitemap is lost too", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a@2025-01-01")
		s.page("/p/a", "A", "https://new.example/")
		got := s.run(lsKnown("/p/a", 100, "https://old.example/"))
		if c := got.page("/p/a").Candidate; c == nil || c.CreatedAt != nil {
			t.Errorf("candidate %+v", c)
		}
	})
	t.Run("the repo changed", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a@2025-01-01")
		s.page("/p/a", "A", "https://github.com/new/repo")
		old := lsKnown("/p/a", 100, "https://app.example/")
		repo := "https://github.com/old/repo"
		old.Candidate.URL, old.Candidate.RepoURL = nil, &repo
		got := s.run(old)
		if c := got.page("/p/a").Candidate; c == nil || c.CreatedAt != nil || lsDeref(c.RepoURL) != "https://github.com/new/repo" {
			t.Errorf("candidate %+v", c)
		}
	})
	t.Run("a page that was read before and had no app has nothing to compare, so it starts over", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a@2025-01-01")
		s.page("/p/a", "A", "https://new.example/", `"datePublished":"2024-05-05"`)
		old := lsKnown("/p/a", 100, "")
		old.Candidate = nil
		got := s.run(old)
		if c := got.page("/p/a").Candidate; c == nil || c.CreatedAt != nil {
			t.Errorf("candidate %+v", c)
		}
	})
}

func TestFiveFailuresEndTheDay(t *testing.T) {
	t.Run("five in a row", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		var paths []string
		for i := 0; i < 8; i++ {
			p := fmt.Sprintf("/p/a%d", i)
			paths = append(paths, p+"@2026-12-0"+fmt.Sprint(8-i))
			s.set(p, lsFile{status: 500})
		}
		s.sitemap(paths...)
		known := []Page{lsKnown("/p/k", 10, "https://k.example/")}
		got := s.run(known...)
		isErr(t, got.err, errFiveFailures)
		distinct := map[string]bool{}
		for _, h := range s.pageHits() {
			distinct[h.Path] = true
		}
		if len(distinct) != 5 {
			t.Errorf("%d pages were tried, want 5: %v", len(distinct), distinct)
		}
		if want := []string{"/p/k"}; !reflect.DeepEqual(got.urls(), want) {
			t.Errorf("pages %v: failed pages are not stored, known pages stay (%v)", got.urls(), want)
		}
	})
	t.Run("a good page in between starts the count again", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		var paths []string
		for i := 0; i < 12; i++ {
			p := fmt.Sprintf("/p/a%02d", i)
			paths = append(paths, p+fmt.Sprintf("@2026-12-%02d", 20-i))
			if i%5 == 4 {
				s.page(p, "Good", "https://x.example/"+p)
			} else {
				s.set(p, lsFile{status: 500})
			}
		}
		s.sitemap(paths...)
		got := s.run()
		if got.err != nil {
			t.Errorf("error: %v", got.err)
		}
		if len(distinctPaths(s.pageHits())) != 12 {
			t.Errorf("%d pages tried", len(distinctPaths(s.pageHits())))
		}
	})
	t.Run("an answer that says gone is no failure", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		var paths []string
		for i := 0; i < 8; i++ {
			p := fmt.Sprintf("/p/a%d", i)
			paths = append(paths, p+"@2026-12-0"+fmt.Sprint(8-i))
			s.set(p, lsFile{status: 410})
		}
		s.sitemap(paths...)
		got := s.run()
		if got.err != nil || len(got.gone) != 8 {
			t.Errorf("err %v, gone %d", got.err, len(got.gone))
		}
	})
	t.Run("a page that is too large and one that cannot be reached count", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		var paths []string
		for i := 0; i < 8; i++ {
			p := fmt.Sprintf("/p/a%d", i)
			paths = append(paths, p+"@2026-12-0"+fmt.Sprint(8-i))
			if i%2 == 0 {
				s.setBody(p, strings.Repeat("x", 2<<20+1))
			} else {
				s.set(p, lsFile{fn: func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }})
			}
		}
		s.sitemap(paths...)
		got := s.run()
		isErr(t, got.err, errFiveFailures)
	})
	t.Run("a page of exactly 2 MB is read", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a")
		page := lsAppPage("A", "https://a.example/")
		s.setBody("/p/a", page+"<!--"+strings.Repeat("x", 2<<20-len(page)-7)+"-->")
		if len(s.files["/p/a"].body) != 2<<20 {
			t.Fatalf("test page has %d bytes", len(s.files["/p/a"].body))
		}
		got := s.run()
		if got.err != nil || got.page("/p/a") == nil || got.page("/p/a").Candidate == nil {
			t.Errorf("err %v, page %+v", got.err, got.page("/p/a"))
		}
	})
}

func lsGzip(s string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

func distinctPaths(h []lsHit) map[string]bool {
	m := map[string]bool{}
	for _, x := range h {
		m[x.Path] = true
	}
	return m
}

func TestForbiddenAndTooManyRequestsEndTheDay(t *testing.T) {
	for _, code := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			s := newLS(t, lsOpenRobots)
			s.sitemap("/p/a@2026-12-03", "/p/b@2026-12-02", "/p/c@2026-12-01")
			s.page("/p/a", "A", "https://a.example/")
			s.set("/p/b", lsFile{status: code})
			s.page("/p/c", "C", "https://c.example/")
			got := s.run(lsKnown("/p/k", 10, "https://k.example/"))
			isErr(t, got.err, errBlocked)
			if d := distinctPaths(s.pageHits()); len(d) != 2 || !d["/p/a"] || !d["/p/b"] {
				t.Errorf("pages tried: %v", d)
			}
			// What was read before stays valid, and what was known stays.
			if want := []string{"/p/a", "/p/k"}; !reflect.DeepEqual(got.urls(), want) {
				t.Errorf("pages %v, want %v", got.urls(), want)
			}
			if got.page("/p/a").Candidate == nil {
				t.Error("a was read and must be kept")
			}
		})
	}
}

func TestTakenDownPagesAreReported(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusGone} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			s := newLS(t, lsOpenRobots)
			s.sitemap("/p/a", "/p/b", "/p/d")
			s.page("/p/a", "A", "https://a.example/")
			s.set("/p/b", lsFile{status: code})
			s.page("/p/d", "D", "https://d.example/")
			got := s.run(
				lsKnown("/p/a", 100, "https://a.example/"),
				lsKnown("/p/b", 100, "https://b.example/"),
				lsKnown("/p/c", 5, "https://c.example/"), // left the sitemap
				lsKnown("/p/d", 100, "https://d.example/"))
			if got.err != nil {
				t.Fatal(got.err)
			}
			if want := []string{lsURL("/p/b"), lsURL("/p/c")}; !reflect.DeepEqual(got.gone, want) {
				t.Errorf("gone %v, want %v", got.gone, want)
			}
			for _, path := range []string{"/p/b", "/p/c"} {
				p := got.page(path)
				if p == nil || p.Candidate != nil || p.GoneSince == nil || !p.GoneSince.Equal(testNow) {
					t.Errorf("%s: %+v", path, p)
				}
			}
			if p := got.page("/p/a"); p.GoneSince != nil || p.Candidate == nil {
				t.Errorf("a: %+v", p)
			}
			// A page that left the sitemap was not read, so its date of reading stays.
			if p := got.page("/p/c"); !p.ReadAt.Equal(testNow.Add(-5 * 24 * time.Hour)) {
				t.Errorf("c: read at %v", p.ReadAt)
			}
			// A page that answered 404 or 410 was read.
			if p := got.page("/p/b"); !p.ReadAt.Equal(testNow) {
				t.Errorf("b: read at %v", p.ReadAt)
			}
		})
	}
	t.Run("an empty sitemap is an error and nothing is gone", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty list":          lsSitemapXML(),
			"no matching address": lsSitemapXML("/about", "/q/x", "/p/a/b"),
		} {
			s := newLS(t, lsOpenRobots)
			s.setBody("/sitemap.xml", body)
			got := s.run(lsKnown("/p/a", 100, "https://a.example/"), lsKnown("/p/b", 5, "https://b.example/"))
			isErr(t, got.err, errNoPages)
			if len(got.gone) != 0 {
				t.Errorf("%s: gone %v", name, got.gone)
			}
			if len(s.pageHits()) != 0 {
				t.Errorf("%s: pages were read: %v", name, s.pageHits())
			}
			if want := []string{"/p/a", "/p/b"}; !reflect.DeepEqual(got.urls(), want) {
				t.Errorf("%s: pages %v", name, got.urls())
			}
			for _, p := range got.pages {
				if p.GoneSince != nil {
					t.Errorf("%s: %s is gone", name, p.URL)
				}
			}
		}
	})
}

func TestASiteThatIsDownDeletesNothing(t *testing.T) {
	known := []Page{lsKnown("/p/a", 100, "https://a.example/"), lsKnown("/p/b", 5, "https://b.example/")}
	for name, set := range map[string]func(s *lsSite){
		"sitemap 404":     func(s *lsSite) { delete(s.files, "/sitemap.xml") },
		"sitemap 500":     func(s *lsSite) { s.set("/sitemap.xml", lsFile{status: 500}) },
		"sitemap is HTML": func(s *lsSite) { s.setBody("/sitemap.xml", "<html><body>maintenance</body></html>") },
		"sitemap is cut":  func(s *lsSite) { s.setBody("/sitemap.xml", lsSitemapXML("/p/a")[:90]) },
		"connection reset": func(s *lsSite) {
			s.set("/sitemap.xml", lsFile{fn: func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) }})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLS(t, lsOpenRobots)
			set(s)
			got := s.run(known...)
			isErr(t, got.err, errSitemap)
			if len(got.gone) != 0 || len(s.pageHits()) != 0 {
				t.Errorf("gone %v, pages read %v", got.gone, s.pageHits())
			}
			if want := []string{"/p/a", "/p/b"}; !reflect.DeepEqual(got.urls(), want) {
				t.Errorf("pages %v", got.urls())
			}
		})
	}
}

func TestGonePagesAreReportedEveryDay(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/")
	day1 := s.run(lsKnown("/p/a", 100, "https://a.example/"), lsKnown("/p/b", 5, "https://b.example/"))
	if want := []string{lsURL("/p/b")}; !reflect.DeepEqual(day1.gone, want) {
		t.Fatalf("day 1: gone %v", day1.gone)
	}
	first := *day1.page("/p/b").GoneSince
	// Day two: the page is long gone, the news is not told as new, and gone_since stays the day it was found.
	s.clock.Set(testNow.Add(24 * time.Hour))
	day2 := s.run(day1.pages...)
	if want := []string{lsURL("/p/b")}; !reflect.DeepEqual(day2.gone, want) || !day2.page("/p/b").GoneSince.Equal(first) {
		t.Errorf("day 2: gone %v, since %v", day2.gone, day2.page("/p/b").GoneSince)
	}
	if day2.page("/p/b").Candidate != nil {
		t.Error("a gone page has a candidate")
	}
	// The same on a day when the run stops early: no permission, the sitemap broken, the site blocking us.
	for name, set := range map[string]func(s *lsSite){
		"no permission": func(s *lsSite) { s.setBody("/robots.txt", "User-agent: *\nDisallow: /\n") },
		"sitemap down":  func(s *lsSite) { s.set("/sitemap.xml", lsFile{status: 500}) },
		"blocked":       func(s *lsSite) { s.set("/p/a", lsFile{status: 403}) },
	} {
		s2 := newLS(t, lsOpenRobots)
		s2.sitemap("/p/a")
		s2.page("/p/a", "A", "https://a.example/")
		set(s2)
		known := append([]Page(nil), day1.pages...)
		for i := range known {
			known[i].ReadAt = testNow.Add(-100 * 24 * time.Hour) // due, so that the blocked day has something to read
		}
		got := s2.run(known...)
		if got.err == nil {
			t.Errorf("%s: no error", name)
		}
		if want := []string{lsURL("/p/b")}; !reflect.DeepEqual(got.gone, want) {
			t.Errorf("%s: gone %v, want %v", name, got.gone, want)
		}
	}
}

func TestAPageComesBack(t *testing.T) {
	t.Run("it is in the sitemap and answers", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/b")
		s.page("/p/b", "B again", "https://b.example/")
		got := s.run(lsGone("/p/b", 40, 30))
		if got.err != nil {
			t.Fatal(got.err)
		}
		p := got.page("/p/b")
		if p == nil || p.GoneSince != nil || p.Candidate == nil || p.Candidate.Name != "B again" || !p.ReadAt.Equal(testNow) {
			t.Errorf("b: %+v", p)
		}
		if len(got.gone) != 0 {
			t.Errorf("gone %v", got.gone)
		}
	})
	t.Run("it is read at once, though it was read less than 90 days ago", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/b")
		s.page("/p/b", "B", "https://b.example/")
		s.run(lsGone("/p/b", 2, 1))
		if want := []string{"/p/b"}; !reflect.DeepEqual(s.paths("/p/"), want) {
			t.Errorf("read %v", s.paths("/p/"))
		}
	})
	t.Run("it is in the sitemap but still gone", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/b")
		s.set("/p/b", lsFile{status: 410})
		g := lsGone("/p/b", 40, 30)
		got := s.run(g)
		p := got.page("/p/b")
		if p == nil || p.GoneSince == nil || !p.GoneSince.Equal(*g.GoneSince) || p.Candidate != nil {
			t.Errorf("b: %+v", p)
		}
		if want := []string{lsURL("/p/b")}; !reflect.DeepEqual(got.gone, want) {
			t.Errorf("gone %v", got.gone)
		}
	})
	t.Run("it is in the sitemap, and the page does not answer today", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/b")
		s.set("/p/b", lsFile{status: 500})
		got := s.run(lsGone("/p/b", 40, 30))
		if p := got.page("/p/b"); p == nil || p.GoneSince == nil {
			t.Errorf("b: %+v", p)
		}
		if len(got.gone) != 1 {
			t.Errorf("gone %v", got.gone)
		}
	})
}

func TestBrokenSitemapPartTakesNothingDown(t *testing.T) {
	index := func(children ...string) string {
		var b strings.Builder
		b.WriteString(`<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
		for _, c := range children {
			b.WriteString("<sitemap><loc>" + c + "</loc></sitemap>")
		}
		b.WriteString("</sitemapindex>")
		return b.String()
	}
	known := []Page{lsKnown("/p/a", 100, "https://a.example/"), lsKnown("/p/c", 10, "https://c.example/")}
	for name, set := range map[string]func(t *testing.T, s *lsSite){
		"a part answers 500": func(t *testing.T, s *lsSite) { s.set("/s/2.xml", lsFile{status: 500}) },
		"a part is gone":     func(t *testing.T, s *lsSite) { delete(s.files, "/s/2.xml") },
		"a part is cut":      func(t *testing.T, s *lsSite) { s.setBody("/s/2.xml", lsSitemapXML("/p/c")[:80]) },
		"a part is too large": func(t *testing.T, s *lsSite) {
			old := maxSitemapBytes
			maxSitemapBytes = 1 << 10
			t.Cleanup(func() { maxSitemapBytes = old })
			s.setBody("/s/2.xml", lsSitemapXML("/p/c")+strings.Repeat(" ", 2<<10))
		},
		"a part may not be read": func(t *testing.T, s *lsSite) {
			s.setBody("/robots.txt", "User-agent: *\nDisallow: /s/2.xml\n")
		},
		"a part is on another host": func(t *testing.T, s *lsSite) {
			s.setBody("/sitemap.xml", index(lsURL("/s/1.xml"), "https://other.example/s/2.xml"))
		},
		"a part is another index": func(t *testing.T, s *lsSite) {
			s.setBody("/s/2.xml", index(lsURL("/s/3.xml")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newLS(t, lsOpenRobots)
			s.setBody("/sitemap.xml", index(lsURL("/s/1.xml"), lsURL("/s/2.xml")))
			s.setBody("/s/1.xml", lsSitemapXML("/p/a", "/p/b"))
			s.setBody("/s/2.xml", lsSitemapXML("/p/c"))
			s.page("/p/a", "A", "https://a.example/")
			s.set("/p/b", lsFile{status: 410})
			set(t, s)
			got := s.run(append(known, lsKnown("/p/b", 100, "https://b.example/"))...)
			isErr(t, got.err, errSitemapPart)
			// c may be in the part that failed, so it is not gone. b answered 410, so it is.
			if want := []string{lsURL("/p/b")}; !reflect.DeepEqual(got.gone, want) {
				t.Errorf("gone %v, want %v", got.gone, want)
			}
			if p := got.page("/p/c"); p == nil || p.GoneSince != nil || p.Candidate == nil {
				t.Errorf("c: %+v", p)
			}
			// The pages of the parts that were read are read, and the day is not lost.
			if p := got.page("/p/a"); p == nil || !p.ReadAt.Equal(testNow) {
				t.Errorf("a: %+v", p)
			}
		})
	}
	t.Run("more than 50 parts: 50 are read and nothing leaves the sitemap", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		var children []string
		for i := 0; i < 53; i++ {
			children = append(children, lsURL(fmt.Sprintf("/s/%02d.xml", i)))
			s.setBody(fmt.Sprintf("/s/%02d.xml", i), lsSitemapXML(fmt.Sprintf("/p/n%02d", i)))
			s.page(fmt.Sprintf("/p/n%02d", i), "N", "https://x.example/"+fmt.Sprint(i))
		}
		s.setBody("/sitemap.xml", index(children...))
		got := s.run(lsKnown("/p/z", 5, "https://z.example/"))
		isErr(t, got.err, errSitemapPart)
		if n := len(s.paths("/s/")); n != 50 {
			t.Errorf("%d parts were read, want 50", n)
		}
		if len(got.gone) != 0 {
			t.Errorf("gone %v", got.gone)
		}
		if got.page("/p/z") == nil || got.page("/p/z").GoneSince != nil {
			t.Errorf("z: %+v", got.page("/p/z"))
		}
		if len(got.real()) != 51 {
			t.Errorf("%d pages", len(got.real()))
		}
	})
	t.Run("exactly 50 parts are a whole sitemap", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		var children []string
		for i := 0; i < 50; i++ {
			children = append(children, lsURL(fmt.Sprintf("/s/%02d.xml", i)))
			s.setBody(fmt.Sprintf("/s/%02d.xml", i), lsSitemapXML(fmt.Sprintf("/p/n%02d", i)))
			s.page(fmt.Sprintf("/p/n%02d", i), "N", "https://x.example/"+fmt.Sprint(i))
		}
		s.setBody("/sitemap.xml", index(children...))
		got := s.run(lsKnown("/p/z", 5, "https://z.example/"))
		if got.err != nil || len(got.gone) != 1 {
			t.Errorf("err %v, gone %v", got.err, got.gone)
		}
	})
	t.Run("a part that is packed", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.setBody("/sitemap.xml", index(lsURL("/s/1.xml.gz")))
		s.set("/s/1.xml.gz", lsFile{fn: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(lsGzip(lsSitemapXML("/p/a")))
		}})
		s.page("/p/a", "A", "https://a.example/")
		got := s.run()
		if got.err != nil || got.page("/p/a") == nil {
			t.Errorf("err %v", got.err)
		}
	})
}

func TestSitemapEntriesAreChecked(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.setBody("/sitemap.xml", `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
		<url><loc>https://launch.example/p/a</loc><lastmod>2026-01-01</lastmod></url>
		<url><loc>https://launch.example/p/A</loc><lastmod>2026-03-01</lastmod></url>
		<url><loc>https://LAUNCH.example/p/a?utm=1</loc><lastmod>2026-02-01</lastmod></url>
		<url><loc>http://launch.example/p/insecure</loc></url>
		<url><loc>https://other.example/p/elsewhere</loc></url>
		<url><loc>https://user:pw@launch.example/p/login</loc></url>
		<url><loc>https://launch.example:8443/p/port</loc></url>
		<url><loc>https://launch.example/p/ok</loc></url>
	</urlset>`)
	s.page("/p/A", "A", "https://a.example/")
	s.page("/p/ok", "OK", "https://ok.example/")
	got := s.run()
	if got.err != nil {
		t.Fatal(got.err)
	}
	// Three addresses of one page are one page, and the one with the newest date is the one that is read.
	if want := []string{"/p/A", "/p/ok"}; !reflect.DeepEqual(s.paths("/p/"), want) {
		t.Errorf("read %v, want %v", s.paths("/p/"), want)
	}
	if len(got.real()) != 2 {
		t.Errorf("%d pages: %v", len(got.real()), got.urls())
	}
}

func TestDeadlineKeepsTheResults(t *testing.T) {
	setup := func(t *testing.T) *lsSite {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a@2026-12-05", "/p/b@2026-12-04", "/p/c@2026-12-03", "/p/d@2026-12-02")
		for _, p := range []string{"/p/a", "/p/b", "/p/c", "/p/d"} {
			s.page(p, "N"+p, "https://x.example/"+p)
		}
		return s
	}
	t.Run("the context ends between two pages", func(t *testing.T) {
		s := setup(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s.each = func(path string) {
			if path == "/p/c" {
				cancel()
			}
		}
		got := s.runWith(ctx, lsLimits(t), lsKnown("/p/k", 10, "https://k.example/"))
		isErr(t, got.err, errTimeUp)
		isErr(t, got.err, context.Canceled)
		if want := []string{"/p/a", "/p/b", "/p/k"}; !reflect.DeepEqual(got.urls(), want) {
			t.Errorf("pages %v, want %v", got.urls(), want)
		}
		if want := []string{lsURL("/p/k")}; !reflect.DeepEqual(got.gone, want) { // the sitemap was read whole before the time was up
			t.Errorf("gone %v, want %v", got.gone, want)
		}
		if p := got.page("/p/a"); p == nil || p.Candidate == nil {
			t.Errorf("a: %+v", p)
		}
	})
	t.Run("a deadline in the middle of a slow page is not a failure", func(t *testing.T) {
		s := setup(t)
		s.set("/p/b", lsFile{fn: func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }})
		// Every page after b would be a fifth failure if the time being up counted as one.
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		got := s.runWith(ctx, lsLimits(t))
		isErr(t, got.err, errTimeUp)
		isErr(t, got.err, context.DeadlineExceeded)
		if errors.Is(got.err, errFiveFailures) {
			t.Error("the time being up was counted as a failure")
		}
		if want := []string{"/p/a"}; !reflect.DeepEqual(got.urls(), want) {
			t.Errorf("pages %v, want %v", got.urls(), want)
		}
	})
	t.Run("four failures and then the time is up are not five failures", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a@2026-12-09", "/p/b@2026-12-08", "/p/c@2026-12-07", "/p/d@2026-12-06", "/p/e@2026-12-05")
		for _, p := range []string{"/p/a", "/p/b", "/p/c", "/p/d"} {
			s.set(p, lsFile{status: 500})
		}
		s.set("/p/e", lsFile{fn: func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }})
		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		got := s.runWith(ctx, lsLimits(t))
		isErr(t, got.err, errTimeUp)
		if errors.Is(got.err, errFiveFailures) {
			t.Error("the time being up was counted as the fifth failure")
		}
	})
	t.Run("a context that is over at the start reads nothing", func(t *testing.T) {
		s := setup(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		got := s.runWith(ctx, lsLimits(t), lsKnown("/p/k", 10, "https://k.example/"))
		isErr(t, got.err, errTimeUp)
		if len(s.hits) != 0 {
			t.Errorf("requests %v", s.hits)
		}
		if want := []string{"/p/k"}; !reflect.DeepEqual(got.urls(), want) {
			t.Errorf("pages %v", got.urls())
		}
	})
}

func TestASlowPageDoesNotHoldUpTheRun(t *testing.T) {
	old := pageTimeout
	pageTimeout = 50 * time.Millisecond
	defer func() { pageTimeout = old }()
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a@2026-12-05", "/p/slow@2026-12-04", "/p/c@2026-12-03")
	s.page("/p/a", "A", "https://a.example/")
	s.set("/p/slow", lsFile{fn: func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }})
	s.page("/p/c", "C", "https://c.example/")
	start := time.Now()
	got := s.run()
	if got.err != nil {
		t.Fatal(got.err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	if got.page("/p/a") == nil || got.page("/p/c") == nil || got.page("/p/slow") != nil {
		t.Errorf("pages %v", got.urls())
	}
	// Five slow pages in a row end the day.
	s = newLS(t, lsOpenRobots)
	var paths []string
	for i := 0; i < 7; i++ {
		p := fmt.Sprintf("/p/s%d", i)
		paths = append(paths, p)
		s.set(p, lsFile{fn: func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }})
	}
	s.sitemap(paths...)
	got = s.run()
	isErr(t, got.err, errFiveFailures)
}

func TestFormatChangeIsNamed(t *testing.T) {
	read := func(t *testing.T, withApp, without int) lsRun {
		s := newLS(t, lsOpenRobots)
		var paths []string
		for i := 0; i < withApp+without; i++ {
			p := fmt.Sprintf("/p/a%02d", i)
			paths = append(paths, p)
			if i < without {
				s.setBody(p, "<html><body>a page of a new design</body></html>")
			} else {
				s.page(p, "N", "https://x.example/"+p)
			}
		}
		s.sitemap(paths...)
		return s.run()
	}
	got := read(t, 9, 11)
	isErr(t, got.err, errFormatChanged)
	if len(got.real()) != 20 {
		t.Errorf("%d pages: the results still count", len(got.real()))
	}
	withApp := 0
	for _, p := range got.pages {
		if p.Candidate != nil {
			withApp++
		}
	}
	if withApp != 9 {
		t.Errorf("%d pages with an app", withApp)
	}
	if got := read(t, 10, 10); got.err != nil {
		t.Errorf("exactly half is not more than half: %v", got.err)
	}
	if got := read(t, 0, 19); got.err != nil {
		t.Errorf("19 pages are too few to tell: %v", got.err)
	}
	if got := read(t, 0, 20); !errors.Is(got.err, errFormatChanged) {
		t.Errorf("20 pages without an app: %v", got.err)
	}
}

func TestAPageWithoutAppDataIsReadNotFailed(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a", "/p/b", "/p/c", "/p/d", "/p/e", "/p/f", "/p/g")
	for _, p := range []string{"/p/a", "/p/b", "/p/c", "/p/d", "/p/e", "/p/f"} {
		s.setBody(p, "<html>no data</html>")
	}
	s.page("/p/g", "G", "https://g.example/")
	got := s.run()
	if got.err != nil {
		t.Fatalf("%v: six pages without data are no failures", got.err)
	}
	if p := got.page("/p/a"); p == nil || p.Candidate != nil || p.GoneSince != nil || !p.ReadAt.Equal(testNow) {
		t.Errorf("a: %+v", p)
	}
	// Read again only after the refresh time.
	s2 := newLS(t, lsOpenRobots)
	s2.sitemap("/p/a")
	s2.setBody("/p/a", "<html>no data</html>")
	again := s2.run(got.pages...)
	if len(s2.pageHits()) != 0 {
		t.Errorf("a was read again at once: %v", again.err)
	}
	// A page with an app that has no link at all is stored without a candidate.
	s3 := newLS(t, lsOpenRobots)
	s3.sitemap("/p/a")
	s3.setBody("/p/a", `<script type="application/ld+json">{"@type":"SoftwareApplication","name":"Linkless","url":"https://launch.example/p/a","sameAs":["https://twitter.com/x"]}</script>`)
	got = s3.run()
	if p := got.page("/p/a"); p == nil || p.Candidate != nil {
		t.Errorf("a page without any link gave %+v", p)
	}
}

func TestDeletedPageThatShowsTheHomePage(t *testing.T) {
	s := newLS(t, "User-agent: *\nDisallow: /p/secret\n")
	s.sitemap("/p/gone@2026-12-09", "/p/same@2026-12-08", "/p/query@2026-12-07", "/p/moved@2026-12-06", "/p/toprivate@2026-12-05", "/p/soft@2026-12-04", "/p/nonmatching@2026-12-03")
	s.setBody("/", "<html><body>Welcome to the site</body></html>")
	s.set("/p/gone", lsFile{to: "/"})
	s.set("/p/soft", lsFile{to: "/"})
	s.set("/p/same", lsFile{to: "/p/Same/"})
	s.setBody("/p/Same/", lsAppPage("Same", "https://same.example/"))
	s.set("/p/query", lsFile{to: "/p/query?ref=home"})
	s.setBody("/p/query?ref=home", lsAppPage("Query", "https://q.example/"))
	s.set("/p/moved", lsFile{to: "/p/new-home"})
	s.page("/p/new-home", "Moved", "https://moved.example/", `"datePublished":"2020-01-01"`)
	s.set("/p/toprivate", lsFile{to: "/p/secret-room"})
	s.page("/p/secret-room", "Secret", "https://secret.example/")
	s.set("/p/nonmatching", lsFile{to: "/p/two/levels"})
	s.page("/p/two/levels", "Levels", "https://levels.example/")

	got := s.run(lsKnown("/p/gone", 100, "https://old.example/"), lsKnown("/p/toprivate", 100, "https://keep.example/"), lsOldLine())
	if got.err != nil {
		t.Fatal(got.err)
	}
	// Sent to the home page, or to an address that is no product page: gone, like a 404.
	for _, path := range []string{"/p/gone", "/p/soft", "/p/nonmatching"} {
		if p := got.page(path); p == nil || p.GoneSince == nil || p.Candidate != nil {
			t.Errorf("%s: %+v", path, p)
		}
	}
	// A difference only in capitals, a final slash or the query is the same page.
	for _, path := range []string{"/p/same", "/p/query"} {
		if p := got.page(path); p == nil || p.GoneSince != nil || p.Candidate == nil || p.Candidate.SourceURL != lsURL(path) {
			t.Errorf("%s: %+v", path, p)
		}
	}
	// Another product page: it counts as that address, and the old address is gone.
	if p := got.page("/p/new-home"); p == nil || p.Candidate == nil || p.Candidate.SourceURL != lsURL("/p/new-home") || p.Candidate.Name != "Moved" || dateOf(p) != "2020-01-01T00:00:00Z" { // an address that the last complete reading did not have is not older than that, and no more
		t.Errorf("new-home: %+v", p)
	}
	if p := got.page("/p/moved"); p == nil || p.GoneSince == nil || p.Candidate != nil {
		t.Errorf("moved: %+v", p)
	}
	// An address that robots.txt does not allow: nothing of it is used, and the known page stays as it was.
	if p := got.page("/p/toprivate"); p == nil || p.Candidate == nil || p.Candidate.Name != "Old /p/toprivate" || p.GoneSince != nil || !p.ReadAt.Before(testNow) {
		t.Errorf("toprivate: %+v", p)
	}
	if p := got.page("/p/secret-room"); p != nil {
		t.Errorf("secret-room is in the results: %+v", p)
	}
	want := []string{lsURL("/p/gone"), lsURL("/p/moved"), lsURL("/p/nonmatching"), lsURL("/p/soft")}
	if !reflect.DeepEqual(got.gone, want) {
		t.Errorf("gone %v, want %v", got.gone, want)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestKnownPagesPassThroughFit(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/")
	p := lsKnown("/p/a", 5, "https://a.example/")
	p.Candidate.CreatedAt = at("9999-12-31T00:00:00Z")
	p.Candidate.Stars = num(-3)
	p.Candidate.Topics = nil
	got := s.run(p)
	c := got.page("/p/a").Candidate
	if c.CreatedAt != nil || c.Stars != nil || c.Topics == nil {
		t.Errorf("candidate %+v", c)
	}
	// The page the caller gave is not changed.
	if p.Candidate.CreatedAt == nil || *p.Candidate.Stars != -3 {
		t.Error("the input was changed")
	}
	// A date of a page that is written by its author and is far in the future is dropped by fit too.
	s2 := newLS(t, lsOpenRobots)
	s2.sitemap("/p/b")
	s2.page("/p/b", "B", "https://b.example/", `"datePublished":"9999-12-31"`)
	got = s2.run()
	if c := got.page("/p/b").Candidate; c == nil || c.CreatedAt != nil {
		t.Errorf("candidate %+v", c)
	}
	// Also a date before 1970.
	s2.page("/p/b", "B", "https://b.example/", `"datePublished":"1901-01-01"`)
	got = s2.run()
	if c := got.page("/p/b").Candidate; c == nil || c.CreatedAt != nil {
		t.Errorf("candidate %+v", c)
	}
}

func TestPagesAreSortedAndTheSame(t *testing.T) {
	build := func(order []string) lsRun {
		s := newLS(t, lsOpenRobots)
		var paths []string
		for _, p := range append(order, "/p/aa", "/p/zz") {
			paths = append(paths, p+"@2026-12-01")
			s.page(p, "N"+p, "https://x.example/"+p)
		}
		s.sitemap(paths...)
		return s.run(lsKnown("/p/zz", 5, "https://zz.example/"), lsKnown("/p/aa", 5, "https://aa.example/"), lsGone("/p/mm", 5, 5), lsGone("/p/bb", 5, 5))
	}
	one := build([]string{"/p/c", "/p/a", "/p/b"})
	two := build([]string{"/p/b", "/p/c", "/p/a"})
	if !reflect.DeepEqual(one, two) {
		t.Errorf("the order of the sitemap changes the result:\n%v\n%v", one.urls(), two.urls())
	}
	urls := one.urls()
	if !sort.StringsAreSorted(urls) {
		t.Errorf("pages are not sorted: %v", urls)
	}
	if want := []string{lsURL("/p/bb"), lsURL("/p/mm")}; !reflect.DeepEqual(one.gone, want) {
		t.Errorf("gone %v", one.gone)
	}
}

func TestPageJSON(t *testing.T) {
	g := testNow
	p := Page{URL: lsURL("/p/a"), ReadAt: testNow, GoneSince: &g}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"url":"https://launch.example/p/a","read_at":"2026-12-25T00:00:00Z","candidate":null,"gone_since":"2026-12-25T00:00:00Z"}`; string(b) != want {
		t.Errorf("got %s\nwant %s", b, want)
	}
	b, _ = json.Marshal(Page{URL: lsURL("/p/a"), ReadAt: testNow})
	if want := `{"url":"https://launch.example/p/a","read_at":"2026-12-25T00:00:00Z","candidate":null}`; string(b) != want {
		t.Errorf("got %s\nwant %s", b, want)
	}
}

func TestErrorsNameTheSiteAndNoAddress(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/secret-token-a", "/p/secret-token-b")
	s.set("/p/secret-token-a", lsFile{status: 403})
	got := s.run()
	isErr(t, got.err, errBlocked)
	if msg := got.err.Error(); !strings.Contains(msg, "launchsite") || strings.Contains(msg, "secret-token") {
		t.Errorf("error %q", msg)
	}
	for _, e := range []error{errNoPermission, errNoPages, errSitemap, errSitemapPart, errBlocked, errFiveFailures, errFormatChanged, errTimeUp} {
		if e == nil || e.Error() == "" {
			t.Errorf("an error has no text: %v", e)
		}
	}
}

func TestPagesNeedAPattern(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	for _, page := range []string{"", "(", "^https://launch\\.example/p/[^/]+$("} {
		src := lsSource()
		src.Page = page
		_, _, err := Pages(t.Context(), s.c, src, lsLimits(t), nil, testNow)
		if err == nil {
			t.Errorf("pattern %q: no error", page)
		}
	}
	if len(s.hits) != 0 {
		t.Errorf("requests %v", s.hits)
	}
	src := lsSource()
	src.URLs = nil
	if _, _, err := Pages(t.Context(), s.c, src, lsLimits(t), nil, testNow); err == nil {
		t.Error("a source without an address")
	}
}

// The four real sites, with their real robots.txt, the saved pages and the real patterns of policy/sources.json.
func TestPagesOnTheFourSites(t *testing.T) {
	for _, tc := range []struct {
		name, host, path, link string
		fromPage               bool // the date comes from the page and not from the sitemap
	}{
		{"uneed", "www.uneed.best", "/tool/oravo", "https://oravo.ai/", false},
		{"tinylaunch", "www.tinylaunch.com", "/launch/33889-songhug", "https://songhug.me", true},
		{"peerpush", "peerpush.com", "/p/modeinspect", "https://modeinspect.com/?utm_source=peerpush&ref=peerpush", true},
		{"devhunt", "devhunt.org", "/tool/wufoo", "https://wufoo.com", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := sourceNamed(t, tc.name)
			_, l := realPolicy(t)
			robots := string(robotsFile(t, tc.host))
			html := string(savedPage(t, tc.name))
			c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/robots.txt":
					_, _ = w.Write([]byte(robots))
				case tc.path:
					_, _ = w.Write([]byte(html))
				case strings.TrimPrefix(src.URLs[0], "https://"+tc.host):
					_, _ = w.Write([]byte(`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://` + tc.host + tc.path + `</loc><lastmod>2025-06-10T07:01:00.000Z</lastmod></url>` +
						`<url><loc>https://` + tc.host + `/about</loc></url></urlset>`))
				default:
					http.NotFound(w, r)
				}
			}), tc.host)
			pages, gone, err := Pages(t.Context(), c, src, l, []Page{{URL: src.URLs[0], ReadAt: *at("2020-01-01T00:00:00Z")}}, clock.Now())
			if err != nil || len(gone) != 0 || len(withApp(pages)) != 1 {
				t.Fatalf("err %v, gone %v, %d pages", err, gone, len(pages))
			}
			cand := withApp(pages)[0].Candidate
			if cand == nil || cand.Source != tc.name || cand.Name == "" || cand.Tagline == nil || lsDeref(cand.URL) != tc.link || cand.CreatedAt == nil {
				t.Fatalf("candidate %+v", cand)
			}
			if tc.fromPage == cand.CreatedAt.Equal(*at("2025-06-10T07:01:00Z")) {
				t.Errorf("the date %v comes from the wrong place", cand.CreatedAt)
			}
		})
	}
}

func TestHTTPLinkOfAPageBecomesHTTPS(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a", "/p/b")
	s.page("/p/a", "A", "http://a.example/")
	s.page("/p/b", "B", "https://github.com/own/thing")
	got := s.run()
	if c := got.page("/p/a").Candidate; c == nil || lsDeref(c.URL) != "https://a.example/" {
		t.Errorf("a: %+v", c)
	}
	if c := got.page("/p/b").Candidate; c == nil || lsDeref(c.RepoURL) != "https://github.com/own/thing" || c.URL != nil {
		t.Errorf("b: %+v", c)
	}
}

// The limits of the rulings are numbers in the code, and a test that only used the constants could not see them change.
func TestLimitsAreTheOnesOfTheRulings(t *testing.T) {
	if maxPageBytes != 2<<20 || maxSitemapBytes != 50<<20 || maxChildSitemaps != 50 || failuresPerDay != 5 || formatCheckPages != 20 || maxRobotsBytes != 1<<20 {
		t.Errorf("limits: page %d, sitemap %d, parts %d, failures %d, format %d", maxPageBytes, maxSitemapBytes, maxChildSitemaps, failuresPerDay, formatCheckPages)
	}
	if maxNameRunes != 200 || maxDescriptionRunes != 2000 || maxTopics != 50 || maxCrawlDelay != 5*time.Minute {
		t.Errorf("text limits: %d %d %d", maxNameRunes, maxDescriptionRunes, maxTopics)
	}
}

// withApp are the pages of a state that hold an app.
func withApp(pages []Page) []Page {
	var out []Page
	for _, p := range pages {
		if p.Candidate != nil {
			out = append(out, p)
		}
	}
	return out
}
