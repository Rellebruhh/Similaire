package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

const hnHost = "hn.algolia.com"

func TestShowHNTitles(t *testing.T) {
	for _, tc := range []struct {
		title, name string
		tagline     *string
	}{
		{"Show HN: Wikimile: Pokémon Go for Wikipedia", "Wikimile", str("Pokémon Go for Wikipedia")},
		{"Show HN: I rebuilt 5.3 km of the Berlin Wall in 3D, with its 1984 graffiti", "I rebuilt 5.3 km of the Berlin Wall in 3D, with its 1984 graffiti", nil},
		{"Show HN: Zr – Ruby compiler written in Ruby", "Zr", str("Ruby compiler written in Ruby")},
		{"Show HN: Zr — Ruby compiler", "Zr", str("Ruby compiler")},
		{"Show HN: Zr - Ruby compiler", "Zr", str("Ruby compiler")},
		{"Show HN: Zr: Ruby compiler", "Zr", str("Ruby compiler")},
		{"Show HN: Plain name", "Plain name", nil},
		{"show hn: lower case prefix - and a tagline", "lower case prefix", str("and a tagline")},
		{"No prefix at all - but a tagline", "No prefix at all", str("but a tagline")},
		// the first separator decides, even when a later one would fit
		{"Show HN: One two three four five six - Name: tagline", "One two three four five six - Name: tagline", nil},
		{"Show HN: A - B: C", "A", str("B: C")},
		// exactly 5 words and exactly 40 characters fit; one more does not
		{"Show HN: one two three four five - tagline", "one two three four five", str("tagline")},
		{"Show HN: one two three four five six - tagline", "one two three four five six - tagline", nil},
		{"Show HN: " + strings.Repeat("a", 40) + " - tagline", strings.Repeat("a", 40), str("tagline")},
		{"Show HN: " + strings.Repeat("a", 41) + " - tagline", strings.Repeat("a", 41) + " - tagline", nil},
		{"Show HN: " + strings.Repeat("é", 40) + " - tagline", strings.Repeat("é", 40), str("tagline")},
		// nothing on one side of the separator: no split
		{"Show HN: Name - ", "Name -", nil},
		{"Show HN:  - tagline", "- tagline", nil},
		// a colon without a space after it is not a separator
		{"Show HN: node:fs for the browser", "node:fs for the browser", nil},
		{"Show HN: ", "", nil},
	} {
		name, tagline := splitTitle(tc.title)
		if name != tc.name || (tagline == nil) != (tc.tagline == nil) || tagline != nil && *tagline != *tc.tagline {
			t.Errorf("%q:\n got %q %v\nwant %q %v", tc.title, name, deref(tagline), tc.name, deref(tc.tagline))
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

// hnHit is one hit as the API writes it.
func hnHit(id int, at int64) map[string]any {
	return map[string]any{
		"objectID": strconv.Itoa(id), "title": fmt.Sprintf("Show HN: App%d - tagline", id), "url": fmt.Sprintf("https://app%d.example.org/", id),
		"points": 20, "created_at_i": at, "created_at": time.Unix(at, 0).UTC().Format(time.RFC3339),
	}
}

type hnServer struct {
	mu       sync.Mutex
	requests []url.Values
	pages    [][]any // what the nth request answers with; the last one repeats
	status   int
}

func (s *hnServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodGet || r.Host != hnHost || r.URL.Path != "/api/v1/search_by_date" {
		http.Error(w, "no", http.StatusNotFound)
		return
	}
	s.requests = append(s.requests, r.URL.Query())
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	i := min(len(s.requests)-1, len(s.pages)-1)
	_ = json.NewEncoder(w).Encode(map[string]any{"hits": s.pages[i], "nbHits": 99999999, "nbPages": 1000, "hitsPerPage": 1000})
}

func hackerNews(t *testing.T, pages ...[]any) (*hnServer, *safehttp.Client, *safehttptest.Clock) {
	t.Helper()
	srv := &hnServer{pages: pages}
	c, clock := safehttptest.New(t, srv, hnHost)
	return srv, c, clock
}

func runHN(t *testing.T, c *safehttp.Client, clock *safehttptest.Clock) ([]Candidate, error) {
	t.Helper()
	_, l := realPolicy(t)
	return HackerNews(t.Context(), c, sourceNamed(t, "hackernews"), l, clock.Now())
}

func TestHackerNewsPagesUntilShort(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC).Unix()
	var first, second []any
	for i := 0; i < 1000; i++ {
		first = append(first, hnHit(i+1, now-int64(i)*100))
	}
	oldest := now - 999*100
	// the oldest hit of page 1 comes back on page 2, and one object is on both pages under the same id
	second = []any{hnHit(1000, oldest), hnHit(2000, oldest-5), hnHit(2001, oldest-9)}
	srv, c, clock := hackerNews(t, first, second)
	got, err := runHN(t, c, clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1002 || len(srv.requests) != 2 {
		t.Fatalf("got %d candidates in %d requests, want 1002 in 2", len(got), len(srv.requests))
	}
	q := srv.requests[0]
	if q.Get("tags") != "show_hn" || q.Get("hitsPerPage") != "1000" {
		t.Errorf("query %v", q)
	}
	start := now - 365*86400
	if want := fmt.Sprintf("points>=10,created_at_i>%d,created_at_i<=%d", start, now); q.Get("numericFilters") != want {
		t.Errorf("first filter %q, want %q", q.Get("numericFilters"), want)
	}
	if want := fmt.Sprintf("points>=10,created_at_i>%d,created_at_i<=%d", start, oldest); srv.requests[1].Get("numericFilters") != want {
		t.Errorf("second filter %q, want %q", srv.requests[1].Get("numericFilters"), want)
	}
	if slept := clock.Slept(); len(slept) != 1 || slept[0] != time.Second {
		t.Errorf("one request a second: the client slept %v", slept)
	}
	wellFormed(t, got, clock.Now())
}

func TestHackerNewsNeverTrustsTheHitCount(t *testing.T) {
	srv, c, clock := hackerNews(t, []any{hnHit(1, 1798000000), hnHit(2, 1797999000)})
	if _, err := runHN(t, c, clock); err != nil {
		t.Fatal(err)
	}
	if len(srv.requests) != 1 {
		t.Errorf("nbHits says there is more, and %d requests were made", len(srv.requests))
	}
	if slept := clock.Slept(); len(slept) != 0 {
		t.Errorf("a single request does not wait: %v", slept)
	}
}

func TestHackerNewsLeavesOutPostsWithoutAUrlAndOddOnes(t *testing.T) {
	var page []any
	for i := 1; i <= 30; i++ {
		page = append(page, hnHit(i, 1798000000-int64(i)))
	}
	noURL, nullURL, emptyURL := hnHit(101, 1798000000), hnHit(102, 1798000000), hnHit(103, 1798000000)
	delete(noURL, "url")
	nullURL["url"] = nil
	emptyURL["url"] = ""
	oddTitle := hnHit(104, 1798000000)
	oddTitle["title"] = 12
	nullPoints := hnHit(105, 1798000000)
	nullPoints["points"] = nil
	page = append(page, noURL, nullURL, emptyURL, oddTitle, nullPoints)
	_, c, clock := hackerNews(t, page)
	got, err := runHN(t, c, clock)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, x := range got {
		ids[x.SourceURL] = true
	}
	for _, gone := range []int{101, 102, 103, 104} {
		if ids[fmt.Sprintf("https://news.ycombinator.com/item?id=%d", gone)] {
			t.Errorf("post %d should be left out", gone)
		}
	}
	if len(got) != 31 {
		t.Errorf("got %d candidates, want 30 + the post without points", len(got))
	}
	for _, x := range got {
		if x.Name == "App105" && x.HNPoints != nil {
			t.Error("a post without points has points")
		}
	}
}

func TestHackerNewsTooManyOddPostsIsAnError(t *testing.T) {
	var page []any
	for i := 1; i <= 10; i++ {
		h := hnHit(i, 1798000000-int64(i))
		if i <= 3 {
			h["title"] = []int{i}
		}
		page = append(page, h)
	}
	_, c, clock := hackerNews(t, page)
	if _, err := runHN(t, c, clock); err == nil || !strings.Contains(err.Error(), "3") || !strings.Contains(err.Error(), "10") {
		t.Errorf("got %v", err)
	}
}

func TestHackerNewsFindingNothingIsAnError(t *testing.T) {
	_, c, clock := hackerNews(t, []any{})
	if _, err := runHN(t, c, clock); err == nil {
		t.Error("an empty answer is a changed format, not an empty source")
	}
	_, c, clock = hackerNews(t, []any{map[string]any{"objectID": "1", "title": "Show HN: x"}})
	if _, err := runHN(t, c, clock); err == nil {
		t.Error("only posts without a link is the same")
	}
}

func TestHackerNewsServerErrorIsReturned(t *testing.T) {
	srv, c, clock := hackerNews(t, []any{})
	srv.status = http.StatusServiceUnavailable
	_, err := runHN(t, c, clock)
	var se *safehttp.StatusError
	if !errors.As(err, &se) || se.Code != 503 {
		t.Errorf("got %v", err)
	}
}

func TestHackerNewsBrokenAnswerIsAnError(t *testing.T) {
	c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"hits": "none"}`))
	}), hnHost)
	if _, err := runHN(t, c, clock); err == nil {
		t.Error("no error")
	}
	c, clock = safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>`))
	}), hnHost)
	if _, err := runHN(t, c, clock); err == nil {
		t.Error("no error for html")
	}
}

// A page of 1,000 posts of one second would never move the end of the window. The reader must not loop for ever.
func TestHackerNewsStopsWhenTheEndDoesNotMove(t *testing.T) {
	var page []any
	for i := 0; i < 1000; i++ {
		page = append(page, hnHit(i+1, 1798000000))
	}
	srv, c, clock := hackerNews(t, page)
	_, err := runHN(t, c, clock)
	if err == nil {
		t.Fatal("no error")
	}
	if n := len(srv.requests); n > hnMaxPages+1 {
		t.Errorf("%d requests", n)
	}
}

func TestHackerNewsMovesTheEndBelowAPageOfOneSecond(t *testing.T) {
	var page []any
	for i := 0; i < 1000; i++ {
		page = append(page, hnHit(i+1, 1798000000))
	}
	srv, c, clock := hackerNews(t, page, page, []any{hnHit(5000, 1797999990)})
	got, err := runHN(t, c, clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1001 || len(srv.requests) != 3 {
		t.Errorf("got %d candidates in %d requests", len(got), len(srv.requests))
	}
	// the first page ends at 1798000000, and the same full page again must not ask the same window a third time
	if f := srv.requests[1].Get("numericFilters"); !strings.HasSuffix(f, "created_at_i<=1798000000") {
		t.Errorf("the end moves to the oldest hit: %s", f)
	}
	if f := srv.requests[2].Get("numericFilters"); !strings.HasSuffix(f, "created_at_i<=1797999999") {
		t.Errorf("the end must move at least one second: %s", f)
	}
}

func TestHackerNewsStopsForACancelledContext(t *testing.T) {
	_, c, clock := hackerNews(t, []any{hnHit(1, 1)})
	_, l := realPolicy(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := HackerNews(ctx, c, sourceNamed(t, "hackernews"), l, clock.Now()); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestHackerNewsRealAnswer(t *testing.T) {
	b, err := os.ReadFile("testdata/hn_page.json")
	if err != nil {
		t.Fatal(err)
	}
	c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(b) }), hnHost)
	clock.Set(time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)) // the day the answer was recorded
	got, err := runHN(t, c, clock)
	if err != nil || len(got) != 3 {
		t.Fatalf("%v, %d candidates", err, len(got))
	}
	first := got[0]
	want := Candidate{
		Source: "hackernews", SourceURL: "https://news.ycombinator.com/item?id=51059526", Name: "Touch screens for Home Assistant",
		Tagline: str("esphome / lvgl"), URL: str("https://github.com/MaxGramser/homeassistant_espscreen"),
		Topics: []string{}, CreatedAt: at("2026-12-26T10:26:18Z"), HNPoints: num(54),
	}
	if !reflect.DeepEqual(first, fit(want, clock.Now())) {
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(want)
		t.Errorf("\n got %s\nwant %s", a, b)
	}
	if got[1].Name != "I built a browser from scratch in blood" || got[1].Tagline != nil {
		t.Errorf("second: %+v", got[1])
	}
	if got[2].Name != "Zr" || *got[2].Tagline != "Ruby compiler written in Ruby" {
		t.Errorf("third: %+v", got[2])
	}
	wellFormed(t, got, clock.Now())
}

func TestHackerNewsOldLinksBecomeHTTPS(t *testing.T) {
	h := hnHit(1, 1798000000)
	h["url"] = "http://old.example.org/app"
	_, c, clock := hackerNews(t, []any{h})
	got, err := runHN(t, c, clock)
	if err != nil || *got[0].URL != "https://old.example.org/app" {
		t.Errorf("%v %+v", err, got)
	}
}

func TestHackerNewsAsksOnlyTheListedHost(t *testing.T) {
	_, l := realPolicy(t)
	c, clock := safehttptest.New(t, http.NotFoundHandler(), "other.example.org")
	s := sourceNamed(t, "hackernews")
	_, err := HackerNews(t.Context(), c, s, l, clock.Now())
	if !errors.Is(err, safehttp.ErrHost) {
		t.Errorf("got %v", err)
	}
	s.URLs = nil
	if _, err := HackerNews(t.Context(), c, s, l, clock.Now()); err == nil {
		t.Error("a source without an address is no error")
	}
}

func hnExample(t *testing.T) Candidate {
	t.Helper()
	b, err := os.ReadFile("testdata/hn_page.json")
	if err != nil {
		t.Fatal(err)
	}
	c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(b) }), hnHost)
	got, err := runHN(t, c, clock)
	if err != nil {
		t.Fatal(err)
	}
	return got[0]
}

func TestHackerNewsOddItemsAreCountedOverAllPages(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC).Unix()
	page := func(first, odd int) []any {
		var p []any
		for i := 0; i < 1000; i++ {
			h := hnHit(first+i, now-int64(first+i))
			if i < odd {
				h["title"] = i
			}
			p = append(p, h)
		}
		return p
	}
	last := []any{hnHit(5001, 1), hnHit(5002, 2), map[string]any{"objectID": "5003", "title": 7, "url": "https://x.example/"}}
	// 1,000 good posts and then a last page of 3 with one odd: 1 of 1,003 is fine, 1 of 3 is not a changed format
	_, c, clock := hackerNews(t, page(1, 0), last)
	got, err := runHN(t, c, clock)
	if err != nil || len(got) != 1002 {
		t.Errorf("%d candidates, %v", len(got), err)
	}
	// the odd posts of every page are added up: 150 of the first page and none later is 15 percent of 1,003
	_, c, clock = hackerNews(t, page(1, 150), last[:2])
	if _, err := runHN(t, c, clock); err == nil {
		t.Error("the odd posts of the first page were forgotten")
	}
	// and the other way round
	_, c, clock = hackerNews(t, page(1, 0), append(last[:2:2], map[string]any{"title": 1}, map[string]any{"title": 2}, map[string]any{"title": 3}))
	if _, err := runHN(t, c, clock); err != nil {
		t.Errorf("%v", err)
	}
}
