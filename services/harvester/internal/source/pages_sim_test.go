package source

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"
)

// A simulation of one page over 100 days with fixed seeds. The site changes the page's link, serves error pages, takes
// the page out of the sitemap, fails half of the sitemap, goes down and holds the daily limit to 1 page. The state is
// written to JSON and read back every day, as the job does. The oracle watches every request for the page.
//
// The rule it holds the reader to (rulings 17 to 20): when the candidate of the page has a date D and a link L, then
// at every reading from max(D, first reading) on, the page showed the link L. Said the other way: a date is only claimed
// for a link that was there since that date. And (Task 13) no page is older than the first day the state knew anything
// of the site, whatever the page says: the first run has nothing to start from but its own day.

type simReading struct {
	at   time.Time
	kind string // app, nolink, nodata, 404, 500, home
	link string
}

type simPage struct {
	mu       sync.Mutex
	kind     string
	link     string
	readings []simReading
}

func (p *simPage) set(kind, link string) { p.mu.Lock(); p.kind, p.link = kind, link; p.mu.Unlock() }

func (p *simPage) note(at time.Time) {
	p.mu.Lock()
	p.readings = append(p.readings, simReading{at, p.kind, p.link})
	p.mu.Unlock()
}

// violation says what is wrong with the candidate of the page, or "".
func (p *simPage) violation(e *Page) string {
	if e == nil || e.Candidate == nil || e.Candidate.CreatedAt == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.readings) == 0 {
		return ""
	}
	since := *e.Candidate.CreatedAt
	if first := p.readings[0].at; first.After(since) {
		since = first
	}
	have := sameLink(*e.Candidate)
	for _, r := range p.readings {
		if r.kind == "app" && !r.at.Before(since) && sameLink(Candidate{URL: &r.link}) != have {
			return fmt.Sprintf("date %s with the link %s, but on %s the page showed %s", e.Candidate.CreatedAt.Format("2006-01-02"), have, r.at.Format("2006-01-02"), r.link)
		}
	}
	return ""
}

const simDays = 100

// simulate runs one page for simDays days. With honest set the page never changes its link, claims one date for ever and
// is only hit by outages that must cost it nothing. It returns the first thing that went wrong.
func simulate(t *testing.T, seed int64, refresh int, honest bool) string {
	rng := rand.New(rand.NewSource(seed))
	s := newLS(t, lsOpenRobots)
	page := &simPage{}
	s.each = func(path string) {
		if path == "/p/a" {
			page.note(s.clock.Now())
		}
	}
	l := lsLimits(t)
	l.PageRefreshDays = refresh
	const own = "2020-01-01T00:00:00Z" // what the page claims: older than anything the state can hold
	links := []string{"https://a0.example/"}
	link := links[0]
	var episode string
	var left, outOfMap, failPart, failLeft, down int
	var state []Page
	var firstKnown, firstSeen time.Time // the first day the state held a page, the first day the sitemap listed a
	for day := 1; day <= simDays; day++ {
		now := testNow.Add(time.Duration(day-1) * 24 * time.Hour)
		if !honest && rng.Float64() < 0.012 {
			links = append(links, fmt.Sprintf("https://n%d.example/", len(links)))
			link = links[len(links)-1]
			if rng.Float64() < 0.3 {
				link = links[rng.Intn(len(links))] // a link that was there before
			}
		}
		if left > 0 {
			left--
		} else if rng.Float64() < 0.05 {
			kinds := []string{"404", "500", "nolink", "nodata", "home"}
			if honest {
				kinds = []string{"500"}
			}
			episode, left = kinds[rng.Intn(len(kinds))], 1+rng.Intn(3)
			if episode == "nodata" || episode == "nolink" {
				left = 1 + rng.Intn(40)
			}
		}
		kind := "app"
		if left > 0 {
			kind = episode
		}
		if outOfMap > 0 {
			outOfMap--
		} else if !honest && rng.Float64() < 0.04 {
			outOfMap = 1 + rng.Intn(3)
			if rng.Float64() < 0.3 {
				outOfMap = 5 + rng.Intn(30)
			}
		}
		if failLeft > 0 {
			failLeft--
			if failLeft == 0 {
				failPart = 0
			}
		} else if rng.Float64() < 0.08 {
			failPart, failLeft = 1+rng.Intn(2), 1+rng.Intn(5)
			if rng.Float64() < 0.2 {
				failLeft = 10 + rng.Intn(50)
			}
		}
		if down > 0 {
			down--
		} else if rng.Float64() < 0.03 {
			down = 1 + rng.Intn(2)
		}
		l.PagesPerSitePerRun = 3000
		if x := rng.Float64(); x < 0.3 {
			l.PagesPerSitePerRun = 1 // x is read first, so a is often left waiting
		}

		page.set(kind, link)
		switch kind {
		case "app":
			s.page("/p/a", "A", link, `"datePublished":"`+own+`"`)
		case "nolink":
			s.setBody("/p/a", lsLinkless("/p/a", own))
		case "nodata":
			s.setBody("/p/a", "<html><body>nothing here</body></html>")
		case "404", "500":
			code := 404
			if kind == "500" {
				code = 500
			}
			s.set("/p/a", lsFile{status: code})
		case "home":
			s.set("/p/a", lsFile{to: "/"})
		}
		s.setBody("/", "<html>home</html>")
		s.page("/p/x", "X", "https://x.example/")
		child := [3][]string{nil, {"/p/x@2026-12-31"}, nil}
		if outOfMap == 0 {
			child[2] = []string{"/p/a@2026-11-01"}
		}
		s.setBody("/sitemap.xml", `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>`+lsURL("/s/1.xml")+`</loc></sitemap><sitemap><loc>`+lsURL("/s/2.xml")+`</loc></sitemap></sitemapindex>`)
		for i := 1; i <= 2; i++ {
			if failPart == i && !honest || failPart == 2 && honest {
				s.set(fmt.Sprintf("/s/%d.xml", i), lsFile{status: 500})
			} else {
				s.setBody(fmt.Sprintf("/s/%d.xml", i), lsSitemapXML(child[i]...))
			}
		}
		if down > 0 {
			s.set("/sitemap.xml", lsFile{status: 503})
		}
		if down == 0 && failPart != 2 && outOfMap == 0 && firstSeen.IsZero() {
			firstSeen = now // the sitemap and the part with the page were both read
		}
		run := s.lsDay(now, l, state)
		if len(run.pages) > 0 && firstKnown.IsZero() {
			firstKnown = now
		}
		b, err := json.Marshal(run.pages)
		if err != nil {
			t.Fatal(err)
		}
		state = nil
		if err := json.Unmarshal(b, &state); err != nil {
			t.Fatal(err)
		}
		e := run.page("/p/a")
		if v := page.violation(e); v != "" {
			return fmt.Sprintf("seed %d, refresh %d, day %d: %s", seed, refresh, day, v)
		}
		if e != nil && e.Candidate != nil && e.Candidate.CreatedAt != nil && e.Candidate.CreatedAt.Before(firstKnown) {
			return fmt.Sprintf("seed %d, refresh %d, day %d: the date %s is older than the first day the site was read", seed, refresh, day, dateOf(e))
		}
		if honest && e != nil {
			if e.GoneSince != nil {
				return fmt.Sprintf("seed %d, day %d: an honest page was marked gone", seed, day)
			}
			// Its own date is 2020: it is the first day the address was seen that counts, and no other.
			if e.Candidate != nil && dateOf(e) != firstSeen.Format(time.RFC3339) {
				return fmt.Sprintf("seed %d, refresh %d, day %d: an honest page has the date %s, not the day it was first seen (%s)", seed, refresh, day, dateOf(e), firstSeen.Format(time.RFC3339))
			}
		}
	}
	return ""
}

func TestAPageNeverClaimsADateForALinkThatIsNewer(t *testing.T) {
	for seed := int64(1); seed <= 8; seed++ {
		for _, refresh := range []int{90, 12} {
			if v := simulate(t, seed, refresh, false); v != "" {
				t.Error(v)
			}
		}
	}
}

func TestAnHonestPageKeepsItsDateThroughOutages(t *testing.T) {
	for seed := int64(1); seed <= 3; seed++ {
		for _, refresh := range []int{90, 12} {
			if v := simulate(t, seed, refresh, true); v != "" {
				t.Error(v)
			}
		}
	}
}
