package source

// What the readers of stores and registries that are read page by page have in common: the pause between requests, the
// stop at 1,000 pages, the end of a list that is sorted by a number, and the numbers for the report of a run. The readers
// are in wordpress.go, firefox.go, openvsx.go, mcpregistry.go, huggingface.go and wikidata.go. Names here start with pg or
// carry the word paged, so that they cannot meet those of the other files of the package.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Rellebruhh/Similaire/services/harvester/internal/safehttp"
)

var (
	// errTooManyPages is returned when a list is still going after pgMaxPages requests: it does not end.
	errTooManyPages = errors.New("the list is still going after 1000 pages")
	// errRepeatedCursor is returned when the next page is one that was already asked for: the list goes round in a circle.
	errRepeatedCursor = errors.New("the next page was asked for before")
	// errEndedEarly is returned when a list that is sorted by a number stops giving pages while its items are still above
	// the minimum. It was cut off, and a thousand apps would look as if they were dropped.
	errEndedEarly = errors.New("the list ended before its items fell below the minimum")
	// errNextOffHost is returned when the address of the next page is not on the host and path of the list.
	errNextOffHost = errors.New("the address of the next page is not on the host and path of the list")
	// errCutOff is returned when an answer is cut off in the middle, or is not a list of results.
	errCutOff = errors.New("the answer is cut off or is not a list of results")
	// errEmptyClass is returned when one class of Wikidata has no item. Every class has thousands.
	errEmptyClass = errors.New("a class has no item")
)

// pgMaxPages is the most requests a reader makes to one list.
const pgMaxPages = 1000

// pgInterval is the pause between two requests to a list: one a second.
const pgInterval = time.Second

// Why an item is left out, besides those of storeindex.go.
const (
	leftRepeated  = "listed again on another page"
	leftNotActive = "status is not active"
)

// pagedStats is what a reader found, for the report of a real run. The exported readers drop it.
type pagedStats struct {
	storeStats
	// Requests is the number of requests made.
	Requests int
	// Took is the time from the first request to the end, by the clock of the client, pauses included.
	Took time.Duration
	// Distinct is the number of different items, for a source that lists an item once for every row it has.
	Distinct int
	// PerClass is the number of rows each class of Wikidata gave. ByLanguage says in which language the chosen website of an
	// item was written, and Multi how many items had more than one website. Only Wikidata fills them.
	PerClass   map[string]int
	ByLanguage map[string]int
	Multi      int
	// Repeats is the number of items that came back on a later page of a list that shifted while it was read, Added the
	// number of items a second reading found that the first one had not, and TotalChanged says that the total that the
	// source gives changed between two pages of one reading.
	Repeats      int
	Added        int
	TotalChanged bool
}

// pager makes the requests of one reader: a pause before every request but the first, a stop at pgMaxPages, and the
// numbers of the report.
type pager struct {
	ctx   context.Context
	c     *safehttp.Client
	name  string
	wait  time.Duration
	st    *pagedStats
	begin time.Time
	asked int
}

func newPager(ctx context.Context, c *safehttp.Client, name string, wait time.Duration, st *pagedStats) *pager {
	return &pager{ctx: ctx, c: c, name: name, wait: wait, st: st, begin: c.Now()}
}

// get asks one address. Errors name the source and the host, never the address.
func (p *pager) get(address string, header map[string]string, maxBytes int64) (*safehttp.Reply, error) {
	if p.asked >= pgMaxPages {
		return nil, fmt.Errorf("%s: %w", p.name, errTooManyPages)
	}
	if p.asked > 0 {
		if err := p.c.Sleep(p.ctx, p.wait); err != nil {
			return nil, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	p.asked++
	p.st.Requests = p.asked
	reply, err := p.c.GetPaced(p.ctx, address, header, maxBytes, p.wait)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.name, err)
	}
	return reply, nil
}

// stop writes down the time. It is deferred, so that a failed reading says how long it took too.
func (p *pager) stop() { p.st.Took = p.c.Now().Sub(p.begin) }

// pgOutcome is what a reader says about one item that it could decode.
type pgOutcome struct {
	// score is the number that the list is sorted by: installs, users, downloads or likes.
	score int64
	// id names the product. The first listing of an id stays and the others go.
	id   string
	cand Candidate
	// left is the reason to leave the item out, or "".
	left string
	// bad says that the item does not fit the format, so that it counts for the tenth that a source may lose.
	bad bool
}

// pgPage is what one request of a list gave.
type pgPage struct {
	items []json.RawMessage
	// more says whether the source has more pages after this one.
	more bool
	// total is the number of items in the whole list when the source says it, else nil.
	total *int64
}

// pgList is one list that is read page by page.
type pgList[T any] struct {
	name string
	// min is the number below which an item is left out, or 0 for a list that has none and ends by itself.
	min int64
	// fetch asks the next page.
	fetch func() (pgPage, error)
	// restart makes fetch begin again at the first page, with another page size where the source has one. A list that has a
	// minimum needs it, to be read a second time.
	restart func()
	// handle turns one decoded item into an outcome.
	handle func(v T) pgOutcome
}

// pgPass is what one reading of a list found.
type pgPass struct {
	out  []Candidate
	ids  []string
	odd  int
	reps int
	// shifted says that the total the source gives changed between two pages.
	shifted bool
}

// pgWalk reads a list to its end and returns what it found, before the ends that every reader shares (conclude).
//
// The order of a list sorted by a number can be off by a few places, so the first small item is not the end: the reading
// stops after a page on which no item reaches the minimum. An item that comes back on a later page, because the list
// shifted while it was read, is dropped. But a list that shifts skips an item for every one it repeats, and a skipped app
// of a complete source leaves the catalog for a day. So a reading that dropped a repeat, or saw the total change, is
// followed by a second one with another page size (the source cuts its pages the same way every time, so a reading with the
// same size repeats and skips the same items), and what the first did not have is added after it. Where both have an item the first stays.
// There is no third reading.
//
// A list ends only next to a small item: when the source says there are no more pages, or gives an empty page, the page
// that ended the list must have had an item below the minimum. Otherwise the list was cut off, and is an error. One item
// that does not fit never fails the source, but more than l.MaxSourceLossRatio of all items do.
func pgWalk[T any](spec pgList[T], l Limits, st *pagedStats) ([]Candidate, error) {
	first, err := pgRead(spec, &st.storeStats)
	if err != nil {
		return nil, err
	}
	st.Repeats, st.TotalChanged = first.reps, first.shifted
	if err := tooOdd(first.odd, st.Items, l); err != nil {
		return nil, fmt.Errorf("%s: %w", spec.name, err)
	}
	out := first.out
	if spec.min > 0 && spec.restart != nil && (first.reps > 0 || first.shifted) {
		spec.restart()
		// The second reading's own numbers are thrown away: its items are mostly the first one's again.
		var second storeStats
		again, err := pgRead(spec, &second)
		if err != nil {
			return nil, err
		}
		have := make(map[string]bool, len(first.ids))
		for _, id := range first.ids {
			have[id] = true
		}
		for i, id := range again.ids {
			if !have[id] {
				out = append(out, again.out[i])
				st.Added++
			}
		}
	}
	return out, nil
}

// pgRead is one reading of a list from its first page to its end.
func pgRead[T any](spec pgList[T], st *storeStats) (pgPass, error) {
	var (
		res    pgPass
		seen   = map[string]bool{}
		total  *int64
		onLast bool // the last page that was read had an item below the minimum
	)
	for {
		page, err := spec.fetch()
		if err != nil {
			return pgPass{}, err
		}
		raw, more := page.items, page.more
		if page.total != nil {
			if total != nil && *total != *page.total {
				res.shifted = true
			}
			total = page.total
		}
		if len(raw) == 0 {
			more = false
		}
		st.Items += len(raw)
		items, n := decodeEach[T](raw)
		if len(raw) > 0 && len(items) == 0 {
			// Nothing says whether the minimum was reached on this page, so the list must not end here.
			return pgPass{}, fmt.Errorf("%s: none of the %d items of a page fits the format: the format has probably changed", spec.name, len(raw))
		}
		res.odd += n
		for range n {
			st.leave(leftOdd)
		}
		reached, below := false, false
		for _, v := range items {
			o := spec.handle(v)
			if spec.min > 0 {
				if o.score >= spec.min {
					reached = true
				} else {
					below = true
					st.leave(leftBelowMin)
					continue
				}
			}
			if o.left != "" {
				st.leave(o.left)
				if o.bad {
					res.odd++
				}
				continue
			}
			if seen[o.id] {
				st.leave(leftRepeated)
				res.reps++
				continue
			}
			seen[o.id] = true
			res.out = append(res.out, o.cand)
			res.ids = append(res.ids, o.id)
		}
		onLast = below
		if spec.min > 0 && len(items) > 0 && !reached {
			break
		}
		if !more {
			if spec.min > 0 && !onLast {
				return pgPass{}, fmt.Errorf("%s: %w", spec.name, errEndedEarly)
			}
			break
		}
	}
	return res, nil
}

// pgSegment says whether s can stand as one part of a path, written out as it is, without leaving its place.
func pgSegment(s string) bool {
	return strings.TrimSpace(s) != "" && s != "." && s != ".."
}

// pgDate reads a date in a layout, or nil. fit decides later whether the gate takes it.
func pgDate(layout, s string) *time.Time {
	t, err := time.Parse(layout, strings.TrimSpace(s))
	if err != nil {
		return nil
	}
	return &t
}

// pgCount is a whole number from a source, or 0 when it gave none that can be one.
func pgCount(f *float64) int64 {
	if n := count(f); n != nil {
		return *n
	}
	return 0
}
