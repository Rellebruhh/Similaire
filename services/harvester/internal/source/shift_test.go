package source

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// pgShifts is the stores that are read by page number or offset, where a list that changes while it is read shifts.
func pgShifts() []pgStore {
	var out []pgStore
	for _, p := range pgStores() {
		if p.name == "WordPress" || p.name == "Firefox" || p.name == "OpenVSX" {
			out = append(out, p)
		}
	}
	return out
}

// pgSwitching answers the first requests from one list and all later ones from another: the list changes while it is read.
func pgSwitching(p pgStore, before, after [][]pgItem, switchAfter int) http.HandlerFunc {
	a, b := p.serve(before), p.serve(after)
	n := 0
	return func(w http.ResponseWriter, r *http.Request) {
		n++
		if n <= switchAfter {
			a(w, r)
			return
		}
		b(w, r)
	}
}

func pgIDList(p pgStore, ids ...string) []pgItem {
	var out []pgItem
	for _, id := range ids {
		if strings.HasPrefix(id, "s") {
			out = append(out, p.small(id))
		} else {
			out = append(out, p.good(id))
		}
	}
	return out
}

// pgSorted is the names of a list, sorted.
func pgSorted(list []Candidate) []string {
	n := pgNames(list)
	sort.Strings(n)
	return n
}

func TestAShiftingListIsReadTwice(t *testing.T) {
	for _, p := range pgShifts() {
		t.Run(p.name, func(t *testing.T) {
			before := [][]pgItem{pgIDList(p, "g1", "g2", "g3"), pgIDList(p, "g4", "g5", "g6"), pgIDList(p, "g7", "s1")}
			t.Run("an item is put in front: one is read twice and the new one is skipped", func(t *testing.T) {
				after := [][]pgItem{pgIDList(p, "new", "g1", "g2"), pgIDList(p, "g3", "g4", "g5"), pgIDList(p, "g6", "g7", "s1")}
				list, st, err, log, clock := pgRun(t, p.read, p.source, pgSwitching(p, before, after, 1))
				if err != nil {
					t.Fatal(err)
				}
				var want []string
				for _, id := range []string{"new", "g1", "g2", "g3", "g4", "g5", "g6", "g7"} {
					want = append(want, p.good(id).name(p))
				}
				sort.Strings(want)
				if got := pgSorted(list); !reflect.DeepEqual(got, want) {
					t.Errorf("got %v\nwant %v", got, want)
				}
				if st.Repeats != 1 || st.Added != 1 || log.n() != 6 || st.Requests != 6 {
					t.Errorf("repeats %d, added %d, requests %d (%d counted)", st.Repeats, st.Added, log.n(), st.Requests)
				}
				// The first reading's order comes first, then what the second one added.
				if list[len(list)-1].Name != p.good("new").name(p) {
					t.Errorf("last is %q: what the second reading added goes last", list[len(list)-1].Name)
				}
				// The pause of a second is kept between the two readings too.
				if got := clock.Slept(); len(got) != 5 {
					t.Errorf("pauses %v, want 5", got)
				}
				for _, d := range clock.Slept() {
					if d != time.Second {
						t.Errorf("pause of %v", d)
					}
				}
			})
			t.Run("an item is taken out in front: nothing is read twice and one is skipped", func(t *testing.T) {
				after := [][]pgItem{pgIDList(p, "g2", "g3", "g4"), pgIDList(p, "g5", "g6", "g7"), pgIDList(p, "s1")}
				list, st, err, log, _ := pgRun(t, p.read, p.source, pgSwitching(p, before, after, 1))
				if err != nil {
					t.Fatal(err)
				}
				have := map[string]bool{}
				for _, c := range list {
					have[c.Name] = true
				}
				for _, id := range []string{"g2", "g3", "g4", "g5", "g6", "g7"} {
					if !have[p.good(id).name(p)] {
						t.Errorf("%s is missing: %v", id, pgSorted(list))
					}
				}
				// No repeat tells it, but the total of the list changed while it was read.
				if st.Repeats != 0 || !st.TotalChanged || st.Added != 1 || log.n() != 6 {
					t.Errorf("repeats %d, total changed %v, added %d, requests %d", st.Repeats, st.TotalChanged, st.Added, log.n())
				}
			})
		})
	}
}

func TestAReadingWithoutRepeatsAsksNothingTwice(t *testing.T) {
	for _, p := range pgStores() {
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{pgIDList(p, "a", "b"), pgIDList(p, "c", "d"), pgIDList(p, "e")}
			if p.min != 0 {
				pages = append(pages, pgIDList(p, "s1"))
			}
			list, st, err, log, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			if log.n() != len(pages) || st.Repeats != 0 || st.Added != 0 || st.TotalChanged || len(list) != 5 {
				t.Errorf("%d requests for %d pages, repeats %d, added %d, total changed %v", log.n(), len(pages), st.Repeats, st.Added, st.TotalChanged)
			}
		})
	}
}

func TestAReadingWithRepeatsIsFollowedByOneMore(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			// A static list that repeats b: the second reading finds nothing new, and there is no third.
			pages := [][]pgItem{pgIDList(p, "a", "b"), pgIDList(p, "b", "c"), pgIDList(p, "s1")}
			list, st, err, log, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil {
				t.Fatal(err)
			}
			if log.n() != 6 || st.Repeats != 1 || st.Added != 0 || len(list) != 3 {
				t.Errorf("%d requests, repeats %d, added %d, %d items", log.n(), st.Repeats, st.Added, len(list))
			}
		})
	}
}

func TestWhereBothReadingsHaveAnItemTheFirstStays(t *testing.T) {
	for _, p := range pgShifts() {
		t.Run(p.name, func(t *testing.T) {
			first := pgItem{id: "b", score: p.min * 3, label: "from the first reading"}
			second := pgItem{id: "b", score: p.min * 3, label: "from the second reading"}
			before := [][]pgItem{{p.good("a"), first}, {first, p.good("c")}, {p.small("s1")}}
			after := [][]pgItem{{p.good("a"), second}, {second, p.good("c")}, {p.small("s1")}}
			list, _, err, _, _ := pgRun(t, p.read, p.source, pgSwitching(p, before, after, 3))
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(pgNames(list), "|")
			if !strings.Contains(got, "from the first reading") || strings.Contains(got, "from the second reading") {
				t.Errorf("got %v", pgNames(list))
			}
		})
	}
}

func TestASecondReadingThatFailsIsAnError(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{pgIDList(p, "a", "b"), pgIDList(p, "b", "c"), pgIDList(p, "s1")}
			inner := p.serve(pages)
			calls := 0
			h := func(w http.ResponseWriter, r *http.Request) {
				calls++
				if calls > 3 {
					http.Error(w, "boom", http.StatusInternalServerError)
					return
				}
				inner(w, r)
			}
			list, _, err, _, _ := pgRun(t, p.read, p.source, h)
			if err == nil || list != nil || !strings.Contains(err.Error(), "500") {
				t.Errorf("got %d items and %v", len(list), err)
			}
		})
	}
}

func TestBothReadingsShareTheLimitOfRequests(t *testing.T) {
	p := pgStoreNamed(t, "WordPress")
	// 600 pages of one item, the second page repeats the first item, then a page with a small one: a reading is 601
	// requests, and the second one may only make what is left of 1,000.
	var pages [][]pgItem
	for i := 1; i <= 600; i++ {
		pages = append(pages, []pgItem{p.good(fmt.Sprintf("u%d", i))})
	}
	pages[1] = append(pages[1], p.good("u1"))
	pages = append(pages, []pgItem{p.small("s1")})
	list, st, err, log, clock := pgRun(t, p.read, p.source, p.serve(pages))
	if !errors.Is(err, errTooManyPages) || list != nil {
		t.Fatalf("got %d items and %v", len(list), err)
	}
	if log.n() != pgMaxPages || st.Requests != pgMaxPages {
		t.Errorf("%d requests (%d counted), want exactly %d for both readings together", log.n(), st.Requests, pgMaxPages)
	}
	for _, d := range clock.Slept() {
		if d != time.Second {
			t.Fatalf("a pause of %v", d)
		}
	}
	if len(clock.Slept()) != pgMaxPages-1 {
		t.Errorf("%d pauses, want %d: also one between the readings", len(clock.Slept()), pgMaxPages-1)
	}
}

func TestAListEndsOnlyNextToASmallItem(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			sequences := map[string][][]pgItem{
				// One early small item, then a page without items that promises more.
				"an empty page after an early small item": {
					pgIDList(p, "a", "s1", "b"), {}, pgIDList(p, "c", "d"), pgIDList(p, "s2"),
				},
				// One item with no count, and a source that says the page is the last while every item on it is large.
				"the last page has no small item": {
					pgIDList(p, "a", "s1", "b"), pgIDList(p, "c", "d"),
				},
				"the last page has none, after several small ones before": {
					pgIDList(p, "a", "s1"), pgIDList(p, "b", "s2"), pgIDList(p, "c", "d"),
				},
			}
			for what, pages := range sequences {
				t.Run(what, func(t *testing.T) {
					list, _, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
					if !errors.Is(err, errEndedEarly) || list != nil {
						t.Errorf("got %d items and %v", len(list), err)
					}
				})
			}
		})
	}
}

func TestAListThatEndsNextToASmallItemIsFine(t *testing.T) {
	for _, p := range pgStores() {
		if p.min == 0 {
			continue
		}
		t.Run(p.name, func(t *testing.T) {
			pages := [][]pgItem{pgIDList(p, "a", "s1", "b"), pgIDList(p, "c", "d", "s2")}
			list, _, err, _, _ := pgRun(t, p.read, p.source, p.serve(pages))
			if err != nil || len(list) != 4 {
				t.Errorf("got %d items and %v", len(list), err)
			}
		})
	}
}

// pgSized is a store with the name of the parameter that sets the page size, and the sizes of the first and the second
// reading.
type pgSized struct {
	pgStore
	param         string
	first, second string
}

func pgSizedStores() []pgSized {
	var out []pgSized
	for _, p := range pgShifts() {
		switch p.name {
		case "WordPress":
			out = append(out, pgSized{p, "request[per_page]", "100", "80"})
		case "Firefox":
			out = append(out, pgSized{p, "page_size", "50", "40"})
		case "OpenVSX":
			out = append(out, pgSized{p, "size", "100", "80"})
		}
	}
	return out
}

// pgCut is a list of ids cut into pages of size.
func pgCut(p pgStore, ids []string, size int) [][]pgItem {
	var pages [][]pgItem
	for len(ids) > 0 {
		n := min(size, len(ids))
		pages = append(pages, pgIDList(p, ids[:n]...))
		ids = ids[n:]
	}
	return pages
}

// pgDeterministic serves a list whose repeats and gaps depend only on the page size: with one size the source always
// gives one item twice and leaves out another, with the other size it does the same to other items.
func pgDeterministic(s pgSized, sizes *[]string) http.HandlerFunc {
	var base []string
	for i := 1; i <= 250; i++ {
		base = append(base, fmt.Sprintf("g%03d", i))
	}
	view := func(size string) []string {
		var out []string
		skip, twice := "g100", "g200" // what the first page size does
		if size == s.second {
			skip, twice = "g150", "g050" // and what the other one does
		}
		for _, id := range base {
			if id == skip {
				continue
			}
			out = append(out, id)
			if id == twice {
				out = append(out, id)
			}
		}
		return append(out, "s1", "s2", "s3")
	}
	return func(w http.ResponseWriter, r *http.Request) {
		size := r.URL.Query().Get(s.param)
		*sizes = append(*sizes, size)
		n, _ := strconv.Atoi(size)
		if n == 0 {
			http.Error(w, "no page size", http.StatusBadRequest)
			return
		}
		s.serve(pgCut(s.pgStore, view(size), n))(w, r)
	}
}

func TestTheSecondReadingUsesAnotherPageSize(t *testing.T) {
	for _, s := range pgSizedStores() {
		t.Run(s.name, func(t *testing.T) {
			var sizes []string
			list, st, err, log, _ := pgRun(t, s.read, s.source, pgDeterministic(s, &sizes))
			if err != nil {
				t.Fatal(err)
			}
			// Every item: the one the first size leaves out comes from the second reading, the one the second size leaves
			// out was in the first.
			if len(list) != 250 || st.Repeats != 1 || st.Added != 1 {
				t.Errorf("%d items, repeats %d, added %d", len(list), st.Repeats, st.Added)
			}
			have := map[string]bool{}
			for _, c := range list {
				have[c.Name] = true
			}
			for _, id := range []string{"g100", "g150", "g050", "g200"} {
				if !have[s.good(id).name(s.pgStore)] {
					t.Errorf("%s is missing", id)
				}
			}
			if list[len(list)-1].Name != s.good("g100").name(s.pgStore) {
				t.Errorf("the item of the second reading goes last, got %q", list[len(list)-1].Name)
			}
			// The first reading asks for the usual size, and only the second one for the other.
			switched := 0
			for i, got := range sizes {
				want := s.first
				if switched > 0 {
					want = s.second
				}
				if got != want {
					if switched == 0 && got == s.second {
						switched = i
						continue
					}
					t.Fatalf("request %d asked for size %q, want %q: %v", i, got, want, sizes)
				}
			}
			if switched == 0 || sizes[0] != s.first || sizes[len(sizes)-1] != s.second || log.n() != len(sizes) {
				t.Errorf("sizes asked for: %v", sizes)
			}
		})
	}
}

func TestAFirstReadingWithoutRepeatsAsksOnlyTheUsualSize(t *testing.T) {
	for _, s := range pgSizedStores() {
		t.Run(s.name, func(t *testing.T) {
			var sizes []string
			inner := func(w http.ResponseWriter, r *http.Request) {
				sizes = append(sizes, r.URL.Query().Get(s.param))
				var ids []string
				for i := 1; i <= 120; i++ {
					ids = append(ids, fmt.Sprintf("g%03d", i))
				}
				n, _ := strconv.Atoi(r.URL.Query().Get(s.param))
				s.serve(pgCut(s.pgStore, append(ids, "s1"), n))(w, r)
			}
			if _, _, err, _, _ := pgRun(t, s.read, s.source, inner); err != nil {
				t.Fatal(err)
			}
			for _, got := range sizes {
				if got != s.first {
					t.Errorf("asked for size %q: %v", got, sizes)
					break
				}
			}
		})
	}
}
