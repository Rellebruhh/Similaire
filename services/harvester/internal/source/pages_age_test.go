package source

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Rulings 17 and 18: a page can not be older than the last day it was not there. The date of a page is whatever its
// author wrote, so the state remembers when the whole sitemap was last read, and an address that was not in the state
// at that reading can not be older than it.

var (
	day1 = testNow
	day2 = testNow.Add(24 * time.Hour)
	day3 = testNow.Add(48 * time.Hour)
)

// lsDay runs the site on a given day with the state of the day before.
func (s *lsSite) lsDay(day time.Time, l Limits, known []Page) lsRun {
	s.t.Helper()
	s.clock.Set(day)
	return s.runWith(s.t.Context(), l, known...)
}

func dateOf(p *Page) string {
	if p == nil || p.Candidate == nil || p.Candidate.CreatedAt == nil {
		return "<none>"
	}
	return p.Candidate.CreatedAt.UTC().Format(time.RFC3339)
}

func TestAPageThatAppearsLaterCannotBeOld(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	one := s.lsDay(day1, l, nil)
	if one.err != nil {
		t.Fatal(one.err)
	}
	// Day 1 is the first run: there is no reading before it, so a page is not older than today, whatever it says.
	if got := dateOf(one.page("/p/a")); got != "2026-12-25T00:00:00Z" {
		t.Fatalf("day 1: date %s", got)
	}
	if line := one.line(); line == nil || !line.ReadAt.Equal(day1) || line.Candidate != nil || line.GoneSince != nil {
		t.Fatalf("day 1: the line of the sitemap is %+v", line)
	}

	// Day 2: b appears. It claims last year (datePublished), c claims last year in the sitemap (lastmod), d is
	// honest and from today, e has a date that is before the reading but after nothing, f has no date of its own.
	s.sitemap("/p/a", "/p/b", "/p/c@2025-02-01", "/p/d", "/p/e", "/p/f")
	s.page("/p/b", "B", "https://b.example/", `"datePublished":"2025-01-01"`)
	s.page("/p/c", "C", "https://c.example/")
	s.page("/p/d", "D", "https://d.example/", `"datePublished":"2026-12-26T10:00:00Z"`)
	s.page("/p/e", "E", "https://e.example/", `"datePublished":"2026-12-24T23:59:59Z"`)
	s.page("/p/f", "F", "https://f.example/")
	two := s.lsDay(day2, l, one.pages)
	if two.err != nil {
		t.Fatal(two.err)
	}
	for path, want := range map[string]string{
		"/p/b": "2026-12-25T00:00:00Z", // the reading of day 1, which did not have it
		"/p/c": "2026-12-25T00:00:00Z",
		"/p/d": "2026-12-26T10:00:00Z", // an honest page from today keeps its own date
		"/p/e": "2026-12-25T00:00:00Z", // just before the reading is raised to it
		"/p/f": "<none>",               // without a date of its own it stays without one
	} {
		if got := dateOf(two.page(path)); got != want {
			t.Errorf("%s: date %s, want %s", path, got, want)
		}
	}
	if got := dateOf(two.page("/p/a")); got != "2026-12-25T00:00:00Z" {
		t.Errorf("a was in the state, so it keeps its date: %s", got)
	}
	if nb := two.page("/p/b").NotBefore; nb == nil || !nb.Equal(day1) {
		t.Errorf("b: not_before %v", nb)
	}
	if nb := two.page("/p/a").NotBefore; nb == nil || !nb.Equal(day1) {
		t.Errorf("a: not_before %v, want the first day", nb)
	}
	if line := two.line(); line == nil || !line.ReadAt.Equal(day2) {
		t.Errorf("day 2: the line is %+v, want the reading of day 2", line)
	}
}

func TestTheFirstRunTrustsNoDateOlderThanToday(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	l.PagesPerSitePerRun = 1
	s.sitemap("/p/a@2026-12-03", "/p/b@2026-12-02", "/p/c@2026-12-01")
	for _, p := range []string{"/p/a", "/p/b", "/p/c"} {
		s.page(p, "N"+p, "https://x.example/"+p, `"datePublished":"2019-05-05"`)
	}
	got := s.lsDay(day1, l, nil)
	if got.err != nil {
		t.Fatal(got.err)
	}
	if d := dateOf(got.page("/p/a")); d != "2026-12-25T00:00:00Z" {
		t.Errorf("a: %s, want the first day, not its own date", d)
	}
	if p := got.page("/p/a"); p.NotBefore == nil || !p.NotBefore.Equal(day1) {
		t.Errorf("a: not_before %v on the first run", p.NotBefore)
	}
	// The addresses that wait are known, so that on the second day they are not taken for new ones. They have no time
	// of reading and no candidate, and they count from the first day.
	for _, path := range []string{"/p/b", "/p/c"} {
		e := got.entry(path)
		if e == nil || !e.ReadAt.IsZero() || e.Candidate != nil || e.GoneSince != nil || e.NotBefore == nil || !e.NotBefore.Equal(day1) {
			t.Errorf("%s waits as %+v", path, e)
		}
	}
	if len(got.gone) != 0 {
		t.Errorf("gone %v", got.gone)
	}
	// Day 2: the pages that waited since day 1 were seen on day 1, and they are not older than that.
	two := s.lsDay(day2, l, got.pages)
	if two.err != nil {
		t.Fatal(two.err)
	}
	if d := dateOf(two.page("/p/b")); d != "2026-12-25T00:00:00Z" {
		t.Errorf("b was waiting since day 1 and is older than that: %s", d)
	}
}

func TestWaitingPagesKeepTheirFirstDay(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	l.PagesPerSitePerRun = 1
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/")
	one := s.lsDay(day1, l, nil)
	// Day 2: b and c appear. Only one can be read a day, and b is newer.
	s.sitemap("/p/a", "/p/b@2026-12-26", "/p/c@2026-12-25")
	s.page("/p/b", "B", "https://b.example/", `"datePublished":"2024-01-01"`)
	s.page("/p/c", "C", "https://c.example/", `"datePublished":"2024-01-01"`)
	two := s.lsDay(day2, l, one.pages)
	if two.err != nil {
		t.Fatal(two.err)
	}
	if d := dateOf(two.page("/p/b")); d != "2026-12-25T00:00:00Z" {
		t.Errorf("b: %s", d)
	}
	waits := two.entry("/p/c")
	if waits == nil || !waits.ReadAt.IsZero() || waits.NotBefore == nil || !waits.NotBefore.Equal(day1) {
		t.Fatalf("c waits as %+v", waits)
	}
	// Days 3 to 8: the site is read every day, and nothing changes for c.
	state := two.pages
	for i := 3; i <= 8; i++ {
		s.page("/p/c", "C", "https://c.example/", `"datePublished":"2024-01-01"`)
		l8 := l
		l8.PagesPerSitePerRun = 0 // nothing is read, only the sitemap
		r := s.lsDay(testNow.Add(time.Duration(i-1)*24*time.Hour), l8, state)
		if r.err != nil {
			t.Fatal(r.err)
		}
		state = r.pages
		if e := r.entry("/p/c"); e == nil || e.NotBefore == nil || !e.NotBefore.Equal(day1) {
			t.Fatalf("day %d: c is %+v", i, e)
		}
	}
	// Day 9: c is read, and it is not older than the reading of day 1, though it was seen again on every day since.
	nine := s.lsDay(testNow.Add(8*24*time.Hour), l, state)
	if nine.err != nil {
		t.Fatal(nine.err)
	}
	if d := dateOf(nine.page("/p/c")); d != "2026-12-25T00:00:00Z" {
		t.Errorf("c: %s, want the reading of day 1", d)
	}
	if nb := nine.page("/p/c").NotBefore; nb == nil || !nb.Equal(day1) {
		t.Errorf("c: not_before %v", nb)
	}
}

func TestARestoredPageStartsOver(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	s.sitemap("/p/a", "/p/b")
	s.page("/p/a", "A", "https://a.example/")
	s.page("/p/b", "B", "https://old.example/", `"datePublished":"2020-01-01"`)
	one := s.lsDay(day1, l, nil)
	if d := dateOf(one.page("/p/b")); d != "2026-12-25T00:00:00Z" {
		t.Fatalf("day 1: %s", d)
	}
	// Day 2: b is deleted from the sitemap and is gone.
	s.sitemap("/p/a")
	two := s.lsDay(day2, l, one.pages)
	if p := two.page("/p/b"); p == nil || p.GoneSince == nil || p.Candidate != nil {
		t.Fatalf("day 2: b is %+v", p)
	}
	// Day 3: it comes back with another link and its old date. It is a new page.
	s.sitemap("/p/a", "/p/b")
	s.page("/p/b", "B", "https://new.example/", `"datePublished":"2020-01-01"`)
	three := s.lsDay(day3, l, two.pages)
	if three.err != nil {
		t.Fatal(three.err)
	}
	p := three.page("/p/b")
	if p == nil || p.GoneSince != nil || p.Candidate == nil || deref(p.Candidate.URL) != "https://new.example/" {
		t.Fatalf("day 3: b is %+v", p)
	}
	// Ruling 20: it starts over with the reading that noticed it. This reading has no date, and its age starts today.
	if d := dateOf(p); d != "<none>" {
		t.Errorf("day 3: date %s, want none: the page came back", d)
	}
	if p.NotBefore == nil || !p.NotBefore.Equal(day3) {
		t.Errorf("day 3: not_before %v, want the time of this reading", p.NotBefore)
	}
	// The same when the page was gone because it answered 410 while it was still in the sitemap, and when there never was
	// a complete reading of the sitemap: a page that was gone has no earlier link to compare with.
	for name, line := range map[string][]Page{
		"with an earlier reading of the sitemap":    {{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)}},
		"without an earlier reading of the sitemap": nil,
	} {
		s2 := newLS(t, lsOpenRobots)
		s2.sitemap("/p/b")
		s2.page("/p/b", "B", "https://new.example/", `"datePublished":"2020-01-01"`)
		r := s2.lsDay(day1, l, append([]Page{lsGone("/p/b", 40, 30)}, line...))
		if d := dateOf(r.page("/p/b")); d != "<none>" || r.page("/p/b").NotBefore == nil || !r.page("/p/b").NotBefore.Equal(day1) {
			t.Errorf("a page that answers again, %s: date %s, not_before %v", name, d, r.page("/p/b").NotBefore)
		}
	}
}

func TestAPartlyReadSitemapProvesNothing(t *testing.T) {
	index := func(children ...string) string {
		var b strings.Builder
		b.WriteString(`<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
		for _, c := range children {
			b.WriteString("<sitemap><loc>" + lsURL(c) + "</loc></sitemap>")
		}
		return b.String() + "</sitemapindex>"
	}
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	s.setBody("/sitemap.xml", index("/s/1.xml", "/s/2.xml"))
	s.setBody("/s/1.xml", lsSitemapXML("/p/a"))
	s.setBody("/s/2.xml", lsSitemapXML("/p/b"))
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	s.page("/p/b", "B", "https://b.example/", `"datePublished":"2020-01-01"`)
	one := s.lsDay(day1, l, nil)
	if one.err != nil || one.line() == nil || !one.line().ReadAt.Equal(day1) {
		t.Fatalf("day 1: %v %+v", one.err, one.line())
	}
	// Day 2: part 2 can not be read, and a new page c is in part 1.
	s.set("/s/2.xml", lsFile{status: 500})
	s.setBody("/s/1.xml", lsSitemapXML("/p/a", "/p/c"))
	s.page("/p/c", "C", "https://c.example/", `"datePublished":"2020-01-01"`)
	two := s.lsDay(day2, l, one.pages)
	isErr(t, two.err, errSitemapPart)
	if line := two.line(); line == nil || !line.ReadAt.Equal(day1) {
		t.Errorf("day 2: a partly read sitemap moved the line to %+v", line)
	}
	if p := two.page("/p/b"); p == nil || p.GoneSince != nil {
		t.Errorf("day 2: b is %+v", p)
	}
	// c is new since the last complete reading, whatever else is unknown about the day.
	if d := dateOf(two.page("/p/c")); d != day1.UTC().Format(time.RFC3339) {
		t.Errorf("day 2: c has the date %s", d)
	}
	// Day 3: the whole sitemap again. The line moves, c keeps what it had.
	s.setBody("/s/2.xml", lsSitemapXML("/p/b"))
	three := s.lsDay(day3, l, two.pages)
	if three.err != nil {
		t.Fatal(three.err)
	}
	if line := three.line(); line == nil || !line.ReadAt.Equal(day3) {
		t.Errorf("day 3: the line is %+v", line)
	}
	if nb := three.page("/p/c").NotBefore; nb == nil || !nb.Equal(day1) {
		t.Errorf("day 3: c: not_before %v", nb)
	}
	// Reading that stops for other reasons does not prove anything either.
	for name, set := range map[string]func(*lsSite){
		"empty sitemap":   func(s *lsSite) { s.setBody("/sitemap.xml", lsSitemapXML()) },
		"no permission":   func(s *lsSite) { s.setBody("/robots.txt", "User-agent: *\nDisallow: /\n") },
		"sitemap is cut":  func(s *lsSite) { s.setBody("/sitemap.xml", "<urlset") },
		"sitemap is HTML": func(s *lsSite) { s.setBody("/sitemap.xml", "<html></html>") },
		"time is up":      nil,
	} {
		if set == nil {
			continue
		}
		s2 := newLS(t, lsOpenRobots)
		s2.sitemap("/p/a")
		s2.page("/p/a", "A", "https://a.example/")
		set(s2)
		r := s2.lsDay(day3, l, one.pages)
		if r.err == nil {
			t.Errorf("%s: no error", name)
		}
		if line := r.line(); line == nil || !line.ReadAt.Equal(day1) {
			t.Errorf("%s: the line is %+v", name, line)
		}
	}
}

func TestTheLineOfTheSitemapIsNoPage(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/")
	got := s.lsDay(day1, lsLimits(t), nil)
	for _, g := range got.gone {
		if g == lsURL("/sitemap.xml") {
			t.Error("the sitemap is reported as gone")
		}
	}
	// Later, the state has it and the sitemap lists addresses that do not match: the line is not touched.
	again := s.lsDay(day2, lsLimits(t), got.pages)
	n := 0
	for _, p := range again.pages {
		if isLine(p) {
			n++
			if p.Candidate != nil || p.NotBefore != nil || p.GoneSince != nil {
				t.Errorf("the line holds more than a time: %+v", p)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d lines", n)
	}
	// A state that has the line twice (a copy of an old one) takes the later.
	old := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-48 * time.Hour)}
	new := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)}
	r := s.lsDay(day2, lsLimits(t), []Page{new, old})
	r2 := s.lsDay(day2, lsLimits(t), []Page{old, new})
	if !reflect.DeepEqual(r.pages, r2.pages) {
		t.Error("the order of the state decides")
	}
}

func TestAWaitingAddressThatLeavesIsDroppedNotGone(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	l.PagesPerSitePerRun = 1
	s.sitemap("/p/a@2026-12-02", "/p/b@2026-12-01")
	s.page("/p/a", "A", "https://a.example/")
	s.page("/p/b", "B", "https://b.example/")
	one := s.lsDay(day1, l, nil)
	if e := one.entry("/p/b"); e == nil || !e.ReadAt.IsZero() {
		t.Fatalf("b: %+v", e)
	}
	s.sitemap("/p/a@2026-12-02")
	two := s.lsDay(day2, l, one.pages)
	if e := two.entry("/p/b"); e != nil {
		t.Errorf("b is still in the state: %+v", e)
	}
	if len(two.gone) != 0 {
		t.Errorf("gone %v: b was never listed", two.gone)
	}
}

func TestANotBeforeThatIsNonsenseIsDropped(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a", "/p/b")
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2026-12-20"`)
	s.page("/p/b", "B", "https://b.example/", `"datePublished":"2026-12-20"`)
	future := day1.Add(1000 * 24 * time.Hour)
	ancient := time.Date(1901, 1, 1, 0, 0, 0, 0, time.UTC)
	a, b := lsKnown("/p/a", 100, "https://a.example/"), lsKnown("/p/b", 100, "https://b.example/")
	a.NotBefore, b.NotBefore = &future, &ancient
	line := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-time.Hour)}
	got := s.lsDay(day1, lsLimits(t), []Page{a, b, line})
	for _, path := range []string{"/p/a", "/p/b"} {
		if d := dateOf(got.page(path)); d != "2026-12-20T00:00:00Z" {
			t.Errorf("%s: date %s", path, d)
		}
		// The time that makes no sense is not kept: the page counts from the day it was read.
		if nb := got.page(path).NotBefore; nb == nil || !nb.Equal(day1.Add(-100*24*time.Hour)) {
			t.Errorf("%s: not_before %v", path, nb)
		}
	}
	// The line itself can be wrong too: a time in the future is no reading.
	s2 := newLS(t, lsOpenRobots)
	s2.sitemap("/p/a", "/p/z")
	s2.page("/p/a", "A", "https://a.example/")
	s2.page("/p/z", "Z", "https://z.example/", `"datePublished":"2026-12-20"`)
	r := s2.lsDay(day1, lsLimits(t), []Page{Page{URL: lsURL("/sitemap.xml"), ReadAt: future}})
	// A line from the future is no reading, so z is new today and is not older than today (and not younger).
	if d := dateOf(r.page("/p/z")); d != "2026-12-25T00:00:00Z" {
		t.Errorf("a line from the future moved a date: %s", d)
	}
}

func TestAReadPageKeepsItsNotBefore(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	nb := day1.Add(-30 * 24 * time.Hour)
	a := lsKnown("/p/a", 100, "https://a.example/")
	a.NotBefore = &nb
	got := s.lsDay(day1, lsLimits(t), []Page{a})
	p := got.page("/p/a")
	if p.NotBefore == nil || !p.NotBefore.Equal(nb) || dateOf(p) != nb.UTC().Format(time.RFC3339) {
		t.Errorf("a: not_before %v, date %s", p.NotBefore, dateOf(p))
	}
	// The input was not changed.
	if a.NotBefore != &nb || !nb.Equal(day1.Add(-30*24*time.Hour)) {
		t.Error("the input was changed")
	}
}

func TestTheSameAnswersGiveTheSameState(t *testing.T) {
	build := func(order []string) lsRun {
		s := newLS(t, lsOpenRobots)
		l := lsLimits(t)
		l.PagesPerSitePerRun = 2
		var paths []string
		for _, p := range order {
			paths = append(paths, p+"@2026-12-01")
			s.page(p, "N"+p, "https://x.example/"+p, `"datePublished":"2020-01-01"`)
		}
		s.sitemap(paths...)
		line := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)}
		return s.lsDay(day1, l, []Page{lsKnown("/p/old", 5, "https://old.example/"), line, lsGone("/p/gone", 5, 5)})
	}
	one := build([]string{"/p/c", "/p/a", "/p/e", "/p/b", "/p/d"})
	two := build([]string{"/p/d", "/p/b", "/p/e", "/p/a", "/p/c"})
	if !reflect.DeepEqual(one, two) {
		t.Errorf("the order of the sitemap changes the state")
	}
	a, _ := json.Marshal(one.pages)
	b, _ := json.Marshal(two.pages)
	if string(a) != string(b) {
		t.Error("the files differ")
	}
}

// About 82,000 addresses will be in the state. Reading and writing it, and a run on it, must stay fast.
func TestAHugeStateStaysFast(t *testing.T) {
	const n = 82000
	known := make([]Page, 0, n+1)
	var paths []string
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("/p/app-%05d", i)
		paths = append(paths, p+"@2026-11-01")
		if i%2 == 0 {
			k := lsKnown(p, 10, "https://x.example/"+fmt.Sprint(i))
			k.Candidate.Tagline = str("A description of the app that is not too short, as most of them are.")
			k.Candidate.Topics = []string{"alpha", "beta"}
			k.Candidate.CreatedAt = at("2026-01-01T00:00:00Z")
			known = append(known, k)
		} else {
			nb := day1.Add(-24 * time.Hour)
			known = append(known, Page{URL: lsURL(p), NotBefore: &nb})
		}
	}
	known = append(known, Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)})
	start := time.Now()
	b, err := json.Marshal(known)
	if err != nil {
		t.Fatal(err)
	}
	var back []Page
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d pages: %d bytes as JSON, written and read in %v", len(back), len(b), time.Since(start))
	if time.Since(start) > 30*time.Second {
		t.Errorf("writing and reading took %v", time.Since(start))
	}
	s := newLS(t, lsOpenRobots)
	s.setBody("/sitemap.xml", lsSitemapXML(paths...))
	l := lsLimits(t)
	l.PagesPerSitePerRun = 0
	start = time.Now()
	got := s.lsDay(day1, l, back)
	t.Logf("a run on it: %v", time.Since(start))
	if got.err != nil || len(got.pages) != n+1 {
		t.Fatalf("err %v, %d pages", got.err, len(got.pages))
	}
	if time.Since(start) > 30*time.Second {
		t.Errorf("the run took %v", time.Since(start))
	}
	_ = http.StatusOK
}

// Ruling 19: a page that was read before and had no app then (no structured data, no usable link) has nothing to compare
// with when it has one now, so it counts as a link that changed: no date. Otherwise a stranger could post a page without a
// link, add a new domain later, and have the app skip the wait.

// lsLinkless is a page of the site whose app has no link of its own: the url is the launch page itself and the only other
// link is a social site.
func lsLinkless(path, date string) string {
	return `<script type="application/ld+json">{"@type":"SoftwareApplication","name":"A","url":"` + lsURL(path) + `","sameAs":["https://x.com/someone"],"datePublished":"` + date + `"}</script>`
}

func TestAPageThatGetsItsFirstLinkStartsOver(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	s.sitemap("/p/x")
	s.page("/p/x", "X", "https://x.example/")
	state := s.lsDay(day1, l, nil).pages

	// Day 2: a stranger posts /p/a without a link of its own. It is read the same day and has no app.
	s.sitemap("/p/x", "/p/a")
	s.setBody("/p/a", lsLinkless("/p/a", "2026-12-25T00:00:00Z"))
	two := s.lsDay(day2, l, state)
	if e := two.page("/p/a"); e == nil || e.Candidate != nil || e.ReadAt.IsZero() {
		t.Fatalf("day 2: a is %+v", e)
	}
	state = two.pages

	// Day 50: the link is changed to a domain that was registered that morning. Nothing is read: a was read 48 days ago.
	s.page("/p/a", "A", "https://brand-new.example/", `"datePublished":"2026-12-25T00:00:00Z"`)
	day50 := testNow.Add(49 * 24 * time.Hour)
	fifty := s.lsDay(day50, l, state)
	if fifty.err != nil || fifty.page("/p/a").Candidate != nil {
		t.Fatalf("day 50: %v %+v", fifty.err, fifty.page("/p/a"))
	}
	state = fifty.pages

	// Day 93: it is read again (more than 90 days after day 2). The link is new to us, so it has no date, whatever the
	// page claims, and the app waits like any other.
	s.page("/p/b", "B", "https://b.example/", `"datePublished":"2027-03-26T12:00:00Z"`)
	s.sitemap("/p/x", "/p/a", "/p/b")
	day93 := testNow.Add(92 * 24 * time.Hour)
	last := s.lsDay(day93, l, state)
	if last.err != nil {
		t.Fatal(last.err)
	}
	p := last.page("/p/a")
	if p == nil || p.Candidate == nil || lsDeref(p.Candidate.URL) != "https://brand-new.example/" {
		t.Fatalf("day 93: a is %+v", p)
	}
	if p.Candidate.CreatedAt != nil {
		t.Errorf("day 93: the new link has the date %s: it skipped the wait", dateOf(p))
	}
	// A page that is read for the first time keeps its own date within ruling 17: it was waiting, it is not new here.
	if d := dateOf(last.page("/p/b")); d != "2027-03-26T12:00:00Z" {
		t.Errorf("day 93: an honest new page lost its date: %s", d)
	}
}

func TestAPageWhoseDataWasMissingOnceStartsOver(t *testing.T) {
	// One reading that shows no structured data (an error page, a new design for a day), and then the page is back with
	// the same link: we can not tell it from a page that was pointed at something else, so it has no date.
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	state := []Page{lsKnown("/p/a", 100, "https://a.example/")}
	state[0].Candidate.CreatedAt = at("2020-01-01T00:00:00Z")
	state = append(state, Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)})

	s.setBody("/p/a", "<html><body>Something went wrong</body></html>")
	one := s.lsDay(day1, l, state)
	if p := one.page("/p/a"); p == nil || p.Candidate != nil || !p.ReadAt.Equal(day1) {
		t.Fatalf("the reading without data: %+v", p)
	}
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	again := s.lsDay(testNow.Add(91*24*time.Hour), l, one.pages)
	if again.err != nil {
		t.Fatal(again.err)
	}
	p := again.page("/p/a")
	if p == nil || p.Candidate == nil || p.Candidate.CreatedAt != nil {
		t.Errorf("the page with its old link has %s after a reading without data", dateOf(p))
	}
}

func TestALinkThatWasRemovedAndComesBackStartsOver(t *testing.T) {
	for name, back := range map[string]string{
		"replaced by another link": "https://other.example/",
		"replaced by the same":     "https://a.example/",
	} {
		t.Run(name, func(t *testing.T) {
			s := newLS(t, lsOpenRobots)
			l := lsLimits(t)
			s.sitemap("/p/a")
			s.setBody("/p/a", lsLinkless("/p/a", "2020-01-01")) // the maker took the link away
			old := lsKnown("/p/a", 100, "https://a.example/")
			old.Candidate.CreatedAt = at("2020-01-01T00:00:00Z")
			line := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)}
			one := s.lsDay(day1, l, []Page{old, line})
			if p := one.page("/p/a"); p == nil || p.Candidate != nil {
				t.Fatalf("without a link: %+v", p)
			}
			s.page("/p/a", "A", back, `"datePublished":"2020-01-01"`)
			two := s.lsDay(testNow.Add(91*24*time.Hour), l, one.pages)
			p := two.page("/p/a")
			if p == nil || p.Candidate == nil || lsDeref(p.Candidate.URL) != back {
				t.Fatalf("with the link back: %+v", p)
			}
			if p.Candidate.CreatedAt != nil {
				t.Errorf("date %s", dateOf(p))
			}
		})
	}
}

func TestOnlyAPageThatWasReadBeforeStartsOver(t *testing.T) {
	l := lsLimits(t)
	// Waiting pages that are read for the first time keep their own date (ruling 17), also when they were in the state
	// for weeks, and a page that comes back from gone starts over (ruling 20).
	s := newLS(t, lsOpenRobots)
	s.sitemap("/p/a")
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2026-12-20T00:00:00Z"`)
	nb := day1.Add(-15 * 24 * time.Hour)
	wait := Page{URL: lsURL("/p/a"), NotBefore: &nb}
	line := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)}
	r := s.lsDay(day1, l, []Page{wait, line})
	if d := dateOf(r.page("/p/a")); d != "2026-12-20T00:00:00Z" {
		t.Errorf("a waiting page lost its date: %s", d)
	}
	// Gone, then back: it starts over (ruling 20), see TestARestoredPageStartsOver.
	s2 := newLS(t, lsOpenRobots)
	s2.sitemap("/p/a")
	s2.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	r = s2.lsDay(day1, l, []Page{lsGone("/p/a", 40, 30), line})
	if d := dateOf(r.page("/p/a")); d != "<none>" {
		t.Errorf("a page that came back has the date %s", d)
	}
	// A page that was read with an app and has the same link keeps its date, as before.
	s3 := newLS(t, lsOpenRobots)
	s3.sitemap("/p/a")
	s3.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	k := lsKnown("/p/a", 100, "https://a.example/")
	old := *at("2019-01-01T00:00:00Z")
	k.NotBefore = &old
	r = s3.lsDay(day1, l, []Page{k, line})
	if d := dateOf(r.page("/p/a")); d != "2020-01-01T00:00:00Z" {
		t.Errorf("a page with the same link lost its date: %s", d)
	}
}

// Ruling 20: when a page starts over, its age starts with that reading, for good. The reading that notices it has no date
// and sets not_before to its own time, and every later reading can not be older than that.
func TestAPageThatStartedOverStaysSo(t *testing.T) {
	l := lsLimits(t)
	later := func(d time.Time) time.Time { return d.Add(91 * 24 * time.Hour) }
	want := func(t *testing.T, what string, p *Page, d time.Time) {
		t.Helper()
		if p == nil || p.Candidate == nil {
			t.Fatalf("%s: no candidate: %+v", what, p)
		}
		if got := dateOf(p); got != d.UTC().Format(time.RFC3339) {
			t.Errorf("%s: date %s, want %s", what, got, d.UTC().Format(time.RFC3339))
		}
		if p.NotBefore == nil || !p.NotBefore.Equal(d) {
			t.Errorf("%s: not_before %v, want %v", what, p.NotBefore, d)
		}
	}
	line := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-24 * time.Hour)}

	t.Run("a changed link", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a")
		s.page("/p/a", "A", "https://n1.example/", `"datePublished":"2020-01-01"`)
		old := lsKnown("/p/a", 100, "https://a0.example/")
		old.Candidate.CreatedAt = at("2020-01-01T00:00:00Z")
		one := s.lsDay(day1, l, []Page{old, line})
		if d := dateOf(one.page("/p/a")); d != "<none>" || one.page("/p/a").NotBefore == nil || !one.page("/p/a").NotBefore.Equal(day1) {
			t.Fatalf("the reading that noticed it: date %s, not_before %v", d, one.page("/p/a").NotBefore)
		}
		two := s.lsDay(later(day1), l, one.pages) // the same link as at the reading before
		want(t, "a changed link, read 91 days later", two.page("/p/a"), day1)
	})
	t.Run("a first link", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a")
		s.setBody("/p/a", lsLinkless("/p/a", "2020-01-01"))
		one := s.lsDay(day1, l, []Page{line})
		s.page("/p/a", "A", "https://brand-new.example/", `"datePublished":"2020-01-01"`)
		two := s.lsDay(later(day1), l, one.pages)
		if d := dateOf(two.page("/p/a")); d != "<none>" {
			t.Fatalf("the first link has the date %s", d)
		}
		three := s.lsDay(later(later(day1)), l, two.pages)
		want(t, "a first link, read once more", three.page("/p/a"), later(day1))
	})
	t.Run("coming back from gone", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/a")
		s.page("/p/a", "A", "https://a0.example/", `"datePublished":"2020-01-01"`)
		old := lsKnown("/p/a", 100, "https://a0.example/")
		old.Candidate.CreatedAt = at("2020-01-01T00:00:00Z")
		s.set("/p/a", lsFile{status: 410})
		one := s.lsDay(day1, l, []Page{old, line})
		if p := one.page("/p/a"); p == nil || p.GoneSince == nil {
			t.Fatalf("gone: %+v", p)
		}
		s.page("/p/a", "A", "https://a0.example/", `"datePublished":"2020-01-01"`) // the very same link
		two := s.lsDay(day2, l, one.pages)
		if d := dateOf(two.page("/p/a")); d != "<none>" {
			t.Fatalf("a page that came back has the date %s", d)
		}
		three := s.lsDay(later(day2), l, two.pages)
		want(t, "back from gone, read 91 days later", three.page("/p/a"), day2)
	})
	t.Run("a sitemap that is only partly read for weeks", func(t *testing.T) {
		// The restored page must not be as old as the last complete reading of the sitemap, which is months back.
		s := newLS(t, lsOpenRobots)
		index := `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>` + lsURL("/s/1.xml") + `</loc></sitemap><sitemap><loc>` + lsURL("/s/2.xml") + `</loc></sitemap></sitemapindex>`
		s.setBody("/sitemap.xml", index)
		s.setBody("/s/1.xml", lsSitemapXML("/p/a"))
		s.setBody("/s/2.xml", lsSitemapXML("/p/x"))
		s.page("/p/x", "X", "https://x.example/")
		s.page("/p/a", "A", "https://a0.example/", `"datePublished":"2020-01-01"`)
		state := s.lsDay(day1, l, nil).pages
		s.set("/s/2.xml", lsFile{status: 500}) // from now on one part fails every day
		var last lsRun
		for d := 2; d <= 91; d++ {
			last = s.lsDay(testNow.Add(time.Duration(d-1)*24*time.Hour), l, state)
			state = last.pages
		}
		if line := last.line(); line == nil || !line.ReadAt.Equal(day1) {
			t.Fatalf("the sitemap was not read whole since day 1, but the line is %+v", line)
		}
		day92 := testNow.Add(91 * 24 * time.Hour)
		s.set("/p/a", lsFile{to: "/"}) // taken down: it is sent to the home page
		gone := s.lsDay(day92, l, state)
		if p := gone.page("/p/a"); p == nil || p.GoneSince == nil {
			t.Fatalf("day 92: %+v", p)
		}
		day93 := day92.Add(24 * time.Hour)
		s.page("/p/a", "A", "https://brand-new.example/", `"datePublished":"2020-01-01"`)
		back := s.lsDay(day93, l, gone.pages)
		if d := dateOf(back.page("/p/a")); d != "<none>" || back.page("/p/a").NotBefore == nil || !back.page("/p/a").NotBefore.Equal(day93) {
			t.Fatalf("day 93: date %s, not_before %v: it must not be as old as the sitemap's last complete reading", d, back.page("/p/a").NotBefore)
		}
		again := s.lsDay(later(day93), l, back.pages)
		want(t, "day 184", again.page("/p/a"), day93)
	})
}

// Task 13: a page can not be older than the day we first saw its address. An address that is new to the state counts from
// the last complete reading of the sitemap that did not have it, or from today when there was none.

// A page that waits since the first run and whose link changes before its first reading: nothing compares its link with
// an earlier one, so only its first day holds it back. It is not older than that.
func TestAWaitingPageWhoseLinkChangesIsNotOlderThanTheFirstRun(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	l.PagesPerSitePerRun = 1
	s.sitemap("/p/a@2026-12-25", "/p/b@2026-12-24")
	s.page("/p/a", "A", "https://a.example/")
	s.page("/p/b", "B", "https://honest.example/", `"datePublished":"2019-05-05"`)
	one := s.lsDay(day1, l, nil)
	if one.err != nil {
		t.Fatal(one.err)
	}
	if e := one.entry("/p/b"); e == nil || !e.ReadAt.IsZero() || e.NotBefore == nil || !e.NotBefore.Equal(day1) {
		t.Fatalf("b waits as %+v", e)
	}
	// Days 2 and 3: the owner points the old page somewhere else. It is read for the first time on day 3.
	s.page("/p/b", "B", "https://malware.example/", `"datePublished":"2019-05-05"`)
	l.PagesPerSitePerRun = 3000
	three := s.lsDay(day3, l, one.pages)
	if three.err != nil {
		t.Fatal(three.err)
	}
	p := three.page("/p/b")
	if p == nil || p.Candidate == nil || deref(p.Candidate.URL) != "https://malware.example/" {
		t.Fatalf("b: %+v", p)
	}
	if got := dateOf(p); got != "2026-12-25T00:00:00Z" {
		t.Errorf("b: date %s, want the first day (2026-12-25), not the 2019 it claims", got)
	}
}

// After the state is lost every page is new again, and the day of the reading is the first day of all of them.
func TestALostStateStartsFromToday(t *testing.T) {
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	s.sitemap("/p/a", "/p/b@2025-01-01")
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2020-01-01"`)
	s.page("/p/b", "B", "https://b.example/")
	later := testNow.Add(40 * 24 * time.Hour)
	got := s.lsDay(later, l, nil) // no state at all
	if got.err != nil {
		t.Fatal(got.err)
	}
	for _, path := range []string{"/p/a", "/p/b"} {
		p := got.page(path)
		if d := dateOf(p); d != later.Format(time.RFC3339) {
			t.Errorf("%s: date %s, want the day of the reading", path, d)
		}
		if p.NotBefore == nil || !p.NotBefore.Equal(later) {
			t.Errorf("%s: not_before %v", path, p.NotBefore)
		}
	}
}

// A sitemap that is never read in full has no last complete reading. Every new address then counts from the day it was
// first seen, and not from nothing.
func TestASitemapThatIsNeverCompleteStillDatesNewPages(t *testing.T) {
	index := `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>` + lsURL("/s/1.xml") + `</loc></sitemap><sitemap><loc>` + lsURL("/s/2.xml") + `</loc></sitemap></sitemapindex>`
	s := newLS(t, lsOpenRobots)
	l := lsLimits(t)
	s.setBody("/sitemap.xml", index)
	s.set("/s/2.xml", lsFile{status: 500}) // part 2 never answers
	s.setBody("/s/1.xml", lsSitemapXML("/p/a"))
	s.page("/p/a", "A", "https://a.example/", `"datePublished":"2019-05-05"`)
	s.page("/p/c", "C", "https://c.example/", `"datePublished":"2019-05-05"`)
	one := s.lsDay(day1, l, nil)
	isErr(t, one.err, errSitemapPart)
	if one.line() != nil {
		t.Fatalf("a line of the sitemap after a partial reading: %+v", one.line())
	}
	if d := dateOf(one.page("/p/a")); d != day1.Format(time.RFC3339) {
		t.Errorf("a: date %s", d)
	}
	s.setBody("/s/1.xml", lsSitemapXML("/p/a", "/p/c"))
	two := s.lsDay(day2, l, one.pages)
	isErr(t, two.err, errSitemapPart)
	if d := dateOf(two.page("/p/c")); d != day2.Format(time.RFC3339) {
		t.Errorf("c: date %s, want the day it first appeared (day 2), not 2019", d)
	}
	if d := dateOf(two.page("/p/a")); d != day1.Format(time.RFC3339) {
		t.Errorf("a: date %s, want the day it first appeared (day 1)", d)
	}
}

// A line of the state without not_before was written by the first test run. It counts from the day it was read, or from
// the last complete reading of the sitemap when it was not read yet, or from now, and its date is raised at once, also
// when the page is not read again today.
func TestOldLinesOfTheStateCountFromTheirFirstDay(t *testing.T) {
	l := lsLimits(t)
	l.PagesPerSitePerRun = 0 // nothing is read: only the state is brought up to date
	read := lsKnown("/p/read", 40, "https://r.example/")
	read.Candidate.CreatedAt = at("2019-05-05T00:00:00Z")
	later := lsKnown("/p/later", 40, "https://l.example/")
	later.Candidate.CreatedAt = at("2026-12-10T00:00:00Z") // after the day it was read
	nodate := lsKnown("/p/nodate", 40, "https://n.example/")
	waiting := Page{URL: lsURL("/p/waiting")}
	readDay := day1.Add(-40 * 24 * time.Hour)

	check := func(t *testing.T, got lsRun, waitingFrom time.Time) {
		t.Helper()
		if got.err != nil {
			t.Fatal(got.err)
		}
		if d := dateOf(got.page("/p/read")); d != readDay.Format(time.RFC3339) {
			t.Errorf("read: date %s, want the day it was read", d)
		}
		if nb := got.page("/p/read").NotBefore; nb == nil || !nb.Equal(readDay) {
			t.Errorf("read: not_before %v", nb)
		}
		if d := dateOf(got.page("/p/later")); d != "2026-12-10T00:00:00Z" {
			t.Errorf("later: date %s, a date after the first day stays", d)
		}
		if d := dateOf(got.page("/p/nodate")); d != "<none>" {
			t.Errorf("nodate: date %s, a page without a date stays without one", d)
		}
		if nb := got.page("/p/nodate").NotBefore; nb == nil || !nb.Equal(readDay) {
			t.Errorf("nodate: not_before %v", nb)
		}
		if e := got.entry("/p/waiting"); e == nil || !e.ReadAt.IsZero() || e.NotBefore == nil || !e.NotBefore.Equal(waitingFrom) {
			t.Errorf("waiting: %+v, want not_before %v", e, waitingFrom)
		}
	}
	mk := func() *lsSite {
		s := newLS(t, lsOpenRobots)
		s.sitemap("/p/read", "/p/later", "/p/nodate", "/p/waiting")
		return s
	}
	t.Run("with an earlier complete reading", func(t *testing.T) {
		line := Page{URL: lsURL("/sitemap.xml"), ReadAt: day1.Add(-3 * 24 * time.Hour)}
		check(t, mk().lsDay(day1, l, []Page{read, later, nodate, waiting, line}), line.ReadAt)
	})
	t.Run("without one", func(t *testing.T) {
		check(t, mk().lsDay(day1, l, []Page{read, later, nodate, waiting}), day1)
	})
	t.Run("when the site can not be read at all", func(t *testing.T) {
		s := newLS(t, lsOpenRobots)
		s.setBody("/robots.txt", "User-agent: *\nDisallow: /\n")
		got := s.lsDay(day1, l, []Page{read, later, nodate, waiting})
		isErr(t, got.err, errNoPermission)
		if d := dateOf(got.page("/p/read")); d != readDay.Format(time.RFC3339) {
			t.Errorf("read: date %s, want the day it was read", d)
		}
		if e := got.entry("/p/waiting"); e == nil || e.NotBefore == nil || !e.NotBefore.Equal(day1) {
			t.Errorf("waiting: %+v", e)
		}
	})
}
