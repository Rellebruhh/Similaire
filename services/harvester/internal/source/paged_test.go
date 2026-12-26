package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp/safehttptest"
)

// This file holds what the tests of the six readers that read page by page share, and the tests that go over several
// of them. Names here start with pg so that they cannot meet the helpers of another file of the package.

// pagedReader is a reader that also tells what it found and how many requests it made.
type pagedReader func(context.Context, *safehttp.Client, Source, Limits, time.Time) ([]Candidate, pagedStats, error)

// pgLog writes down every request a test server saw, as host and path with query.
type pgLog struct {
	mu   sync.Mutex
	reqs []string
}

func (l *pgLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, r.Host+r.URL.RequestURI())
}

func (l *pgLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.reqs...)
}

func (l *pgLog) n() int { return len(l.all()) }

// pgRun runs a reader against a test server. The server answers for the hosts of the source and for extra.
func pgRun(t testing.TB, rd pagedReader, source string, h http.HandlerFunc, extra ...string) ([]Candidate, pagedStats, error, *pgLog, *safehttptest.Clock) {
	t.Helper()
	s := sourceNamed(t, source)
	_, l := realPolicy(t)
	log := &pgLog{}
	hosts := append([]string(nil), extra...)
	for _, raw := range s.URLs {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		hosts = append(hosts, u.Host)
	}
	c, clock := safehttptest.New(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.add(r)
		// No reader may ask for more than 1,000 pages: a reader that never stops fails here, and quickly.
		if log.n() > pgMaxPages+100 {
			t.Errorf("the reader asked %d times and does not stop", log.n())
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}), hosts...)
	list, st, err := rd(t.Context(), c, s, l, clock.Now())
	return list, st, err, log, clock
}

func pgJSON(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// pgItem is one item of a test answer. Its id is the slug, name or id of the source, score the number that the reader
// compares with the minimum, label a text that shows which of two listings of the same id was read, and raw an item that
// replaces it as it is.
type pgItem struct {
	id    string
	score int64
	label string
	raw   json.RawMessage
}

// pgStore is one of the readers with a test server that serves pages of pgItems.
type pgStore struct {
	name   string
	source string
	read   pagedReader
	// exported is the Reader of the package.
	exported Reader
	// min is the minimum that stops the reading, 0 for a source that has none.
	min int64
	// serve answers page by page: pages[i] is what the i-th request gets. The last page ends the list as the source
	// does, and a page after it is a 404.
	serve func(pages [][]pgItem) http.HandlerFunc
}

func (p pgStore) good(id string) pgItem {
	if p.min == 0 {
		return pgItem{id: id, score: 1}
	}
	return pgItem{id: id, score: p.min * 3}
}

func (p pgStore) small(id string) pgItem { return pgItem{id: id, score: p.min - 1} }

func (p pgStore) odd() pgItem { return pgItem{id: "odd", raw: json.RawMessage(`42`)} }

// name is the name the reader gives an item of this store.
func (it pgItem) name(p pgStore) string {
	switch p.name {
	case "WordPress":
		return pgLabel(it, "Plugin "+it.id)
	case "Firefox":
		return pgLabel(it, "Addon "+it.id)
	case "OpenVSX":
		return pgLabel(it, "Extension "+it.id)
	case "MCPRegistry":
		return pgLabel(it, "Server "+it.id)
	}
	return pgLabel(it, "Space "+it.id)
}

func pgLabel(it pgItem, fallback string) string {
	if it.label != "" {
		return it.label
	}
	return fallback
}

func pgStores() []pgStore {
	return []pgStore{
		{
			name: "WordPress", source: "wordpress-plugins", read: readWordPress, exported: WordPressPlugins, min: 1000,
			serve: func(pages [][]pgItem) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					n, _ := strconv.Atoi(r.URL.Query().Get("request[page]"))
					if n < 1 || n > len(pages) {
						http.NotFound(w, r)
						return
					}
					items := []any{}
					for _, it := range pages[n-1] {
						if it.raw != nil {
							items = append(items, it.raw)
							continue
						}
						items = append(items, map[string]any{
							"name": pgLabel(it, "Plugin "+it.id), "slug": it.id, "short_description": "About " + it.id,
							"active_installs": it.score, "added": "2020-01-02", "last_updated": "2026-12-01 3:04pm GMT", "tags": map[string]string{"seo": "SEO"},
						})
					}
					pgJSON(w, map[string]any{"info": map[string]any{"page": n, "pages": len(pages), "results": pgTotal(pages)}, "plugins": items})
				}
			},
		},
		{
			name: "Firefox", source: "firefox-addons", read: readFirefox, exported: FirefoxAddons, min: 1000,
			serve: func(pages [][]pgItem) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					n := 1
					if v := r.URL.Query().Get("page"); v != "" {
						n, _ = strconv.Atoi(v)
					}
					if n < 1 || n > len(pages) {
						http.NotFound(w, r)
						return
					}
					items := []any{}
					for _, it := range pages[n-1] {
						if it.raw != nil {
							items = append(items, it.raw)
							continue
						}
						items = append(items, map[string]any{
							"slug": it.id, "name": map[string]string{"en-US": pgLabel(it, "Addon "+it.id)}, "summary": map[string]string{"en-US": "About " + it.id},
							"default_locale": "en-US", "created": "2020-01-02T03:04:05Z", "last_updated": "2026-12-01T03:04:05Z",
							"average_daily_users": it.score, "categories": []string{"privacy-security"},
						})
					}
					var next any
					if n < len(pages) {
						next = fmt.Sprintf("https://addons.mozilla.org/api/v5/addons/search/?page=%d", n+1)
					}
					pgJSON(w, map[string]any{"page_size": 50, "page_count": len(pages), "count": pgTotal(pages), "next": next, "results": items})
				}
			},
		},
		{
			name: "OpenVSX", source: "open-vsx", read: readOpenVSX, exported: OpenVSX, min: 10000,
			serve: func(pages [][]pgItem) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
					at, total := 0, 0
					for _, p := range pages {
						total += len(p)
					}
					var page []pgItem
					found := false
					for _, p := range pages {
						if at == offset {
							page, found = p, true
							break
						}
						at += len(p)
					}
					if !found {
						http.NotFound(w, r)
						return
					}
					items := []any{}
					for _, it := range page {
						if it.raw != nil {
							items = append(items, it.raw)
							continue
						}
						items = append(items, map[string]any{
							"namespace": "pub", "name": it.id, "displayName": pgLabel(it, "Extension "+it.id), "description": "About " + it.id,
							"downloadCount": it.score, "deprecated": false, "timestamp": "2026-12-01T03:04:05.123456Z",
						})
					}
					pgJSON(w, map[string]any{"offset": offset, "totalSize": total, "extensions": items})
				}
			},
		},
		{
			name: "MCPRegistry", source: "mcp-registry", read: readMCPRegistry, exported: MCPRegistry,
			serve: func(pages [][]pgItem) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					n := 0
					if cur := r.URL.Query().Get("cursor"); cur != "" {
						v, err := strconv.Atoi(strings.TrimPrefix(cur, "page-"))
						if err != nil || !strings.HasPrefix(cur, "page-") || v >= len(pages) {
							http.NotFound(w, r)
							return
						}
						n = v
					}
					items := []any{}
					for _, it := range pages[n] {
						if it.raw != nil {
							items = append(items, it.raw)
							continue
						}
						items = append(items, map[string]any{
							"server": map[string]any{"name": "org.test/" + it.id, "title": pgLabel(it, "Server "+it.id), "description": "About " + it.id,
								"websiteUrl": "https://" + it.id + ".example/"},
							"_meta": map[string]any{"io.modelcontextprotocol.registry/official": map[string]any{
								"status": "active", "publishedAt": "2026-01-02T03:04:05.5Z", "updatedAt": "2026-12-01T03:04:05Z"}},
						})
					}
					meta := map[string]any{"count": len(items)}
					if n+1 < len(pages) {
						meta["nextCursor"] = "page-" + strconv.Itoa(n+1)
					}
					pgJSON(w, map[string]any{"servers": items, "metadata": meta})
				}
			},
		},
		{
			name: "HuggingFace", source: "huggingface-spaces", read: readHuggingFace, exported: HuggingFaceSpaces, min: 20,
			serve: func(pages [][]pgItem) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					n := 0
					if cur := r.URL.Query().Get("cursor"); cur != "" {
						v, err := strconv.Atoi(strings.TrimPrefix(cur, "page-"))
						if err != nil || !strings.HasPrefix(cur, "page-") || v >= len(pages) {
							http.NotFound(w, r)
							return
						}
						n = v
					}
					items := []any{}
					for _, it := range pages[n] {
						if it.raw != nil {
							items = append(items, it.raw)
							continue
						}
						items = append(items, map[string]any{
							"id": "owner/" + it.id, "likes": it.score, "createdAt": "2025-03-26T19:26:05.000Z", "lastModified": "2026-02-06T12:47:43.000Z",
							"cardData": map[string]any{"title": pgLabel(it, "Space "+it.id), "short_description": "About " + it.id},
						})
					}
					if n+1 < len(pages) {
						w.Header().Set("Link", fmt.Sprintf(`<https://huggingface.co/api/spaces?sort=likes&direction=-1&limit=1000&full=true&cursor=page-%d>; rel="next"`, n+1))
					}
					pgJSON(w, items)
				}
			},
		},
	}
}

// pgTotal is the number of items of all pages, which the sources that give a total say.
func pgTotal(pages [][]pgItem) int {
	n := 0
	for _, p := range pages {
		n += len(p)
	}
	return n
}

func pgIDs(list []Candidate) []string {
	ids := make([]string, 0, len(list))
	for _, c := range list {
		ids = append(ids, c.SourceURL)
	}
	return ids
}

// pgNames are the names of a list in order.
func pgNames(list []Candidate) []string {
	names := make([]string, 0, len(list))
	for _, c := range list {
		names = append(names, c.Name)
	}
	return names
}

func TestStopsBelowTheMinimum(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			exactly := pgItem{id: "exactly", score: p.min}
			pages := [][]pgItem{
				{p.good("a"), p.good("b")},
				{exactly, p.small("c"), p.small("d")}, // "exactly" reaches the minimum, so the list goes on
				{p.small("e"), p.small("f")},          // no item reaches it: the end
				{p.good("never")},
			}
			list, st, err, log, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != 3 || strings.Contains(strings.Join(pgNames(list), "|"), "never") {
				t.Errorf("got %v", pgNames(list))
			}
			if log.n() != 3 || st.Requests != 3 {
				t.Errorf("%d requests (%d counted), want 3: %v", log.n(), st.Requests, log.all())
			}
			if st.Left[leftBelowMin] != 4 {
				t.Errorf("below the minimum: %v", st.Left)
			}
			wellFormed(t, list, testNow)
		})
	}
}

func TestStopsAfterAPageBelowTheMinimum(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			// The order can be off by a few places: one small item in the middle of a page is no end.
			pages := [][]pgItem{
				{p.good("a"), p.small("early"), p.good("b")},
				{p.good("c"), p.small("d")},
				{p.small("e")},
				{p.good("never")},
			}
			list, _, err, log, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			if got := len(list); got != 3 {
				t.Errorf("got %d items %v, want a, b and c", got, pgNames(list))
			}
			for _, n := range pgNames(list) {
				if strings.Contains(n, "early") || strings.Contains(n, " d") {
					t.Errorf("an item below the minimum was kept: %s", n)
				}
			}
			if log.n() != 3 {
				t.Errorf("%d requests, want 3", log.n())
			}
		})
	}
}

func TestListThatEndsBeforeTheMinimumIsAnError(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			// A source that stops handing out pages while its items are still above the minimum was cut off, and a thousand
			// apps would look dropped.
			list, _, err, _, _ := pgRun(t, p.read, p.source, p.serve([][]pgItem{{p.good("a"), p.good("b")}, {p.good("c")}}))
			if !errors.Is(err, errEndedEarly) || list != nil {
				t.Errorf("got %d items and %v", len(list), err)
			}
		})
	}
}

func TestRepeatedItemsAcrossPages(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			// A list shifts while it is read, so an item comes back. The first listing stays.
			again := p.good("b")
			again.label = "second listing"
			pages := [][]pgItem{{p.good("a"), p.good("b")}, {again, p.good("c")}}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			list, st, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != 3 {
				t.Fatalf("got %v", pgNames(list))
			}
			for _, n := range pgNames(list) {
				if strings.Contains(n, "second listing") {
					t.Errorf("the repeat replaced the first listing: %v", pgNames(list))
				}
			}
			if st.Left[leftRepeated] != 1 {
				t.Errorf("left out: %v", st.Left)
			}
		})
	}
}

func TestOneRequestASecond(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{{p.good("a")}, {p.good("b")}, {p.good("c")}}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			_, st, err, log, clock := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			// A pause before every request but the first, and none after the last.
			want := make([]time.Duration, log.n()-1)
			for i := range want {
				want[i] = time.Second
			}
			if got := clock.Slept(); !reflect.DeepEqual(got, want) || log.n() < 3 {
				t.Errorf("%d requests, pauses %v", log.n(), got)
			}
			if st.Requests != log.n() {
				t.Errorf("counted %d requests, the server saw %d", st.Requests, log.n())
			}
			if st.Took != time.Duration(log.n()-1)*time.Second {
				t.Errorf("took %v", st.Took)
			}
		})
	}
}

func TestRepeatedCursorIsAnError(t *testing.T) {
	// The next page is the one that was just read, or one read before.
	same := func(p pgStore) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			switch p.name {
			case "MCPRegistry":
				pgJSON(w, map[string]any{"servers": []any{map[string]any{
					"server": map[string]any{"name": "org.test/" + r.URL.Query().Get("cursor") + "x", "websiteUrl": "https://a.example/"},
					"_meta":  map[string]any{"io.modelcontextprotocol.registry/official": map[string]any{"status": "active"}},
				}}, "metadata": map[string]any{"nextCursor": "same"}})
			default:
				w.Header().Set("Link", `<https://huggingface.co/api/spaces?sort=likes&direction=-1&limit=1000&full=true&cursor=same>; rel="next"`)
				pgJSON(w, []any{map[string]any{"id": "o/" + r.URL.Query().Get("cursor"), "likes": 500}})
			}
		}
	}
	for _, p := range pgStores() {
		if p.name != "MCPRegistry" && p.name != "HuggingFace" {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			list, _, err, log, _ := pgRun(t, p.read, p.source, same(p))
			if !errors.Is(err, errRepeatedCursor) || list != nil {
				t.Fatalf("got %d items and %v", len(list), err)
			}
			if log.n() > 3 {
				t.Errorf("went on after the repeat: %d requests", log.n())
			}
		})
	}
}

func TestStopsAfter1000Pages(t *testing.T) {
	for _, p := range pgStores() {
		if p.name != "MCPRegistry" && p.name != "WordPress" {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			// A source that never ends: every page is new and above the minimum.
			var h http.HandlerFunc
			switch p.name {
			case "MCPRegistry":
				h = func(w http.ResponseWriter, r *http.Request) {
					n := r.URL.Query().Get("cursor")
					next, _ := strconv.Atoi(strings.TrimPrefix(n, "c"))
					pgJSON(w, map[string]any{"servers": []any{map[string]any{
						"server": map[string]any{"name": "org.test/s" + n, "websiteUrl": "https://a.example/"},
						"_meta":  map[string]any{"io.modelcontextprotocol.registry/official": map[string]any{"status": "active"}},
					}}, "metadata": map[string]any{"nextCursor": "c" + strconv.Itoa(next+1)}})
				}
			default:
				h = func(w http.ResponseWriter, r *http.Request) {
					n := r.URL.Query().Get("request[page]")
					pgJSON(w, map[string]any{"info": map[string]any{"page": 1, "pages": 99999}, "plugins": []any{map[string]any{
						"name": "P" + n, "slug": "p" + n, "active_installs": 5000}}})
				}
			}
			list, st, err, log, _ := pgRun(t, p.read, p.source, h)
			if !errors.Is(err, errTooManyPages) || list != nil {
				t.Fatalf("got %d items and %v", len(list), err)
			}
			if log.n() != 1000 || st.Requests != 1000 {
				t.Errorf("%d requests, want exactly 1000", log.n())
			}
		})
	}
}

func TestPagedOddItemIsLeftOut(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			// 1 odd item in 20: one odd item never fails a source.
			page := []pgItem{p.odd()}
			for i := 0; i < 19; i++ {
				page = append(page, p.good(fmt.Sprintf("good%d", i)))
			}
			pages := [][]pgItem{page}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			list, st, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != 19 || st.Left[leftOdd] != 1 {
				t.Errorf("got %d items, left out %v", len(list), st.Left)
			}
			wellFormed(t, list, testNow)
		})
	}
}

func TestPagedTooManyOddItemsIsAnError(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			// 5 of 20 do not fit, more than the tenth that is allowed: the format has changed.
			var page []pgItem
			for i := 0; i < 5; i++ {
				page = append(page, p.odd())
			}
			good := 15
			if p.min != 0 {
				good = 14 // the small item of the last page is the twentieth
			}
			for i := 0; i < good; i++ {
				page = append(page, p.good(fmt.Sprintf("good%d", i)))
			}
			pages := [][]pgItem{page}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			list, _, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err == nil || list != nil || !strings.Contains(err.Error(), "5 of 20") {
				t.Errorf("got %d items and %v", len(list), err)
			}
		})
	}
}

func TestOddItemsAreCountedOverTheWholeSource(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			// A last page of 3 items with 1 odd one is a third of that page and 1 in 43 of the source.
			var first []pgItem
			for i := 0; i < 40; i++ {
				first = append(first, p.good(fmt.Sprintf("good%d", i)))
			}
			last := []pgItem{p.odd(), p.good("x"), p.good("y")}
			pages := [][]pgItem{first, last}
			if p.min != 0 {
				pages = [][]pgItem{first, {p.odd(), p.good("x"), p.small("y")}, {p.small("z")}}
			}
			if _, _, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages)); err != nil {
				t.Fatalf("one odd item in the last page failed the source: %v", err)
			}
		})
	}
}

func TestAPageOfOddItemsOnlyIsAnError(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			// If no item of a page could be read, nothing says whether the minimum was reached: the list does not end there.
			var junk []pgItem
			for i := 0; i < 50; i++ {
				junk = append(junk, p.odd())
			}
			var firstPage []pgItem
			for i := 0; i < 1000; i++ {
				firstPage = append(firstPage, p.good(fmt.Sprintf("g%d", i)))
			}
			pages := [][]pgItem{firstPage, junk, {p.good("later")}, {p.small("z")}}
			list, _, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err == nil || list != nil {
				t.Errorf("got %d items and %v", len(list), err)
			}
		})
	}
}

func TestAnErrorHalfwayReturnsNothing(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{{p.good("a")}, {p.good("b")}, {p.good("c")}}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			inner := p.serve(pages)
			calls := 0
			h := func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls >= 2 {
					http.Error(w, "boom", http.StatusInternalServerError)
					return
				}
				inner(w, r)
			}
			list, _, err, _, _ := pgRun(t, p.read, p.source, h)
			var se *safehttp.StatusError
			if !errors.As(err, &se) || se.Code != 500 || list != nil {
				t.Errorf("got %d items and %v", len(list), err)
			}
		})
	}
}

func TestPagedReadersAskOnlyTheirListedHost(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{{p.good("a")}}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			_, _, err, log, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			host := pgHost(sourceNamed(t, p.source))
			for _, r := range log.all() {
				if !strings.HasPrefix(r, host+"/") {
					t.Errorf("asked %s, not %s", r, host)
				}
			}
		})
	}
}

func TestPagedErrorsNeverRepeatWhatTheSourceWrote(t *testing.T) {
	const secret = "SECRET-TEXT-OF-A-STRANGER"
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			bodies := map[string]string{
				"broken": `{"info":{"pages":"` + secret + `"},"plugins":[` + secret,
				"wrong":  `"` + secret + `"`,
			}
			for what, body := range bodies {
				_, _, err, _, _ := pgRun(t, p.read, p.source, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
				if err == nil {
					t.Errorf("%s: no error", what)
				} else if strings.Contains(err.Error(), secret) {
					t.Errorf("%s: the error repeats the source: %v", what, err)
				}
			}
		})
	}
}

func TestPagedReadersAreDeterministic(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{{p.good("a"), p.good("b")}, {p.good("c"), p.good("a")}}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			var first []Candidate
			for i := 0; i < 5; i++ {
				got, _, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					first = got
				} else if !reflect.DeepEqual(got, first) {
					t.Fatalf("run %d gave another list", i)
				}
			}
		})
	}
}

func TestExportedPagedReadersAreTheOnesTested(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{{p.good("a")}}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			s := sourceNamed(t, p.source)
			_, l := realPolicy(t)
			c, clock := safehttptest.New(t, p.serve(pages), pgHost(s))
			got, err := p.exported(t.Context(), c, s, l, clock.Now())
			if err != nil || len(got) != 1 || got[0].Source != s.Name {
				t.Errorf("got %v and %v", got, err)
			}
		})
	}
}

func TestPagedReadersNeedTheirMinimum(t *testing.T) {
	// A policy without min_users would make every item reach it and the list would never end by itself.
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			s := sourceNamed(t, p.source)
			s.MinUsers, s.MinLikes = 0, 0
			_, l := realPolicy(t)
			c, clock := safehttptest.New(t, p.serve([][]pgItem{{p.good("a")}}), pgHost(s))
			if _, _, err := p.read(t.Context(), c, s, l, clock.Now()); err == nil {
				t.Error("no error without a minimum")
			}
		})
	}
}

func TestPagedReadersMakeCandidatesTheGateTakes(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{{p.good("a"), p.good("b")}}
			if p.min != 0 {
				pages = append(pages, []pgItem{p.small("z")})
			}
			list, _, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range list {
				if c.Source != p.source || c.SourceURL == "" || c.Topics == nil {
					t.Errorf("candidate %+v", c)
				}
			}
			wellFormed(t, list, testNow)
		})
	}
}

// pgStoreNamed finds a store of pgStores.
func pgStoreNamed(t testing.TB, name string) pgStore {
	t.Helper()
	for _, p := range pgStores() {
		if p.name == name {
			return p
		}
	}
	t.Fatalf("no store %q", name)
	return pgStore{}
}

// pgHost is the host of the first address of a source.
func pgHost(s Source) string {
	u, err := url.Parse(s.URLs[0])
	if err != nil {
		panic(err)
	}
	return u.Host
}

// pgNameless is an item that decodes but has no name.
func pgNameless(p pgStore) pgItem {
	raw := map[string]string{
		"WordPress":   `{"slug":"nameless","active_installs":50000}`,
		"Firefox":     `{"slug":"nameless","average_daily_users":50000,"default_locale":"en-US"}`,
		"OpenVSX":     `{"namespace":"p","name":"","downloadCount":50000}`,
		"MCPRegistry": `{"server":{"name":"","websiteUrl":"https://x.example/"},"_meta":{"io.modelcontextprotocol.registry/official":{"status":"active"}}}`,
	}[p.name]
	if raw == "" {
		return pgItem{}
	}
	return pgItem{raw: json.RawMessage(raw)}
}

func TestPagedNamelessItemsCountForTheTenth(t *testing.T) {
	for _, p := range pgStores() {
		if pgNameless(p).raw == nil {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			// One nameless item is left out. Five in twenty is a changed format.
			for _, nameless := range []int{1, 5} {
				var page []pgItem
				for i := 0; i < nameless; i++ {
					page = append(page, pgNameless(p))
				}
				for i := 0; i < 20-nameless; i++ {
					page = append(page, p.good(fmt.Sprintf("good%d", i)))
				}
				pages := [][]pgItem{page}
				if p.min != 0 {
					pages = [][]pgItem{page, {p.small("z")}}
				}
				list, st, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
				if nameless == 1 && (err != nil || st.Left[leftNoName] != 1 || len(list) != 19) {
					t.Errorf("one nameless: got %d items, %v, left %v", len(list), err, st.Left)
				}
				if nameless == 5 && (err == nil || list != nil) {
					t.Errorf("five nameless: got %d items and %v", len(list), err)
				}
			}
		})
	}
}

func TestPagedAnEmptyPageIsTheEnd(t *testing.T) {
	// A page without items, with a next page promised, must not be followed for ever.
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			inner := p.serve([][]pgItem{{p.good("a")}, {}, {p.good("b")}, {p.small("z")}})
			list, _, err, log, _ := pgRun(t, p.read, p.source, inner)
			if p.min != 0 {
				if !errors.Is(err, errEndedEarly) || list != nil {
					t.Errorf("got %d items and %v", len(list), err)
				}
			} else if err != nil || len(list) != 1 {
				t.Errorf("got %d items and %v", len(list), err)
			}
			if log.n() != 2 {
				t.Errorf("%d requests, want 2: the empty page is the end", log.n())
			}
		})
	}
}

func TestAPausedSourceSaysWhy(t *testing.T) {
	sources, _ := realPolicy(t)
	paused := map[string]bool{}
	for _, s := range sources {
		if s.Paused != "" {
			paused[s.Name] = true
			if n := len([]rune(strings.TrimSpace(s.Paused))); n < 20 {
				t.Errorf("%s is paused with a reason of %d characters: %q", s.Name, n, s.Paused)
			}
		}
	}
	// The MCP registry had over 100,000 entries on 2026-12-27 and is paused; nothing else is.
	if len(paused) != 1 || !paused["mcp-registry"] {
		t.Errorf("paused sources: %v", paused)
	}
}

func TestMCPServersComeThroughGitHubTopics(t *testing.T) {
	topics, err := Topics(policy(t))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, tp := range topics {
		have[tp] = true
	}
	for _, want := range []string{"mcp-server", "mcp", "model-context-protocol"} {
		if !have[want] {
			t.Errorf("topic %q is not searched on GitHub", want)
		}
	}
}
