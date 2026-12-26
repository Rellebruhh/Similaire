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
	reply, err := p.c.Get(p.ctx, address, header, maxBytes)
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

// pgList is one list that is read page by page.
type pgList[T any] struct {
	name string
	// min is the number below which an item is left out, or 0 for a list that has none and ends by itself.
	min int64
	// fetch asks the next page. It says whether the source has more pages after this one.
	fetch func() (items []json.RawMessage, more bool, err error)
	// handle turns one decoded item into an outcome.
	handle func(v T) pgOutcome
}

// pgWalk reads a list to its end and returns what it found, before the ends that every reader shares (conclude).
//
// The order of a list sorted by a number can be off by a few places, so the first small item is not the end: the reading
// stops after a page on which no item reaches the minimum. An item that comes back on a later page, because the list
// shifted while it was read, is dropped. A list that ends without one item below the minimum was cut off, and is an error. One item that does not fit never fails the source, but more than l.MaxSourceLossRatio of all items do.
func pgWalk[T any](spec pgList[T], l Limits, st *pagedStats) ([]Candidate, error) {
	var (
		out   []Candidate
		odd   int
		below bool // an item below the minimum was seen: the list did go down that far
		seen  = map[string]bool{}
	)
	for {
		raw, more, err := spec.fetch()
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			more = false
		}
		st.Items += len(raw)
		items, n := decodeEach[T](raw)
		if len(raw) > 0 && len(items) == 0 {
			// Nothing says whether the minimum was reached on this page, so the list must not end here.
			return nil, fmt.Errorf("%s: none of the %d items of a page fits the format: the format has probably changed", spec.name, len(raw))
		}
		odd += n
		for range n {
			st.leave(leftOdd)
		}
		reached := false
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
					odd++
				}
				continue
			}
			if seen[o.id] {
				st.leave(leftRepeated)
				continue
			}
			seen[o.id] = true
			out = append(out, o.cand)
		}
		if spec.min > 0 && len(items) > 0 && !reached {
			break
		}
		if !more {
			if spec.min > 0 && !below {
				return nil, fmt.Errorf("%s: %w", spec.name, errEndedEarly)
			}
			break
		}
	}
	if err := tooOdd(odd, st.Items, l); err != nil {
		return nil, fmt.Errorf("%s: %w", spec.name, err)
	}
	return out, nil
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
